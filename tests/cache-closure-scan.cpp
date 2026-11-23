// Closure-containment scan of a split dyld shared cache (arm64e, slide info v5), read-only.
//
// Question it answers, for the "slide on instantiate" policy: when an image's data pages are rebased, does every
// pointer in them target either (a) the image itself, (b) an image in its dependency closure (LOAD, WEAK, REEXPORT,
// UPWARD), (c) memory outside every image (the coalesced GOT pages and similar), or (d) memory that needs no rebase
// anyway (TEXT, LINKEDIT, OBJC_RO, or a page without a chain)? Anything else is a pointer into a data page of an image
// that may not be loaded yet, so that page would still hold its on-disk (unrebased) bytes: a HAZARD.
//
// Also reports who owns each page that has a chain (0, 1 or several images; excluded segments), so the policy's
// page bookkeeping can be checked against the real layout, and with --image the page count of one image's closure.
// Prints counts and install names only, never cache bytes.
//
// Usage: cache-closure-scan DIR [--image INSTALL_NAME]... [--hazards N]
//   DIR holds the main file dyld_shared_cache_arm64e and its sub-cache files.

#include "split-cache-reader.h"

using namespace splitcache;

namespace {

struct Counters {
    uint64_t slots = 0, authSlots = 0;
    uint64_t chainErrors = 0;
    uint64_t inGlobalPages = 0;                 // slots whose own address is in no image segment
    uint64_t toSelf = 0, toClosure = 0, toOutside = 0, toOutsideChainPage = 0;
    uint64_t escapeBenign = 0, escapeSharedPage = 0, escapeHazard = 0;
    uint64_t targetOutsideCache = 0;
    uint64_t globalToData = 0;                  // global-page slots that point into some image's chain page (informational)
};

}  // namespace

int main(int argc, char** argv)
{
    if ( argc < 2 ) {
        fprintf(stderr, "usage: %s DIR [--image INSTALL_NAME]... [--hazards N]\n", argv[0]);
        return 2;
    }
    std::vector<std::string> wanted;
    size_t hazardLines = 20;
    for (int i = 2; i < argc; ++i) {
        if ( strcmp(argv[i], "--image") == 0 && i + 1 < argc )
            wanted.push_back(argv[++i]);
        else if ( strcmp(argv[i], "--hazards") == 0 && i + 1 < argc )
            hazardLines = strtoull(argv[++i], nullptr, 10);
        else
            fail("unknown argument", argv[i]);
    }
    loadCache(argv[1]);

    // Dependency graph by install name (path of the images table; no alias handling beyond that).
    std::unordered_map<std::string, uint32_t> byPath;
    uint64_t duplicatePaths = 0;
    for (uint32_t i = 0; i != gImages.size(); ++i)
        duplicatePaths += !byPath.emplace(gImages[i].path, i).second;
    uint64_t depsTotal = 0, depsUnresolved = 0;
    std::set<std::string> unresolved;
    for (Image& image : gImages) {
        for (const std::string& d : image.deps) {
            ++depsTotal;
            auto it = byPath.find(d);
            if ( it == byPath.end() ) {
                ++depsUnresolved;
                unresolved.insert(image.path + " -> " + d);
            }
            else
                image.depIndex.push_back(it->second);
        }
    }
    const size_t words = (gImages.size() + 63) / 64;
    std::vector<std::vector<uint64_t>> closure(gImages.size(), std::vector<uint64_t>(words, 0));
    for (uint32_t root = 0; root != gImages.size(); ++root) {
        std::vector<uint32_t> stack = { root };
        closure[root][root / 64] |= 1ull << (root % 64);
        while ( !stack.empty() ) {
            const uint32_t at = stack.back();
            stack.pop_back();
            for (uint32_t d : gImages[at].depIndex) {
                if ( !(closure[root][d / 64] >> (d % 64) & 1) ) {
                    closure[root][d / 64] |= 1ull << (d % 64);
                    stack.push_back(d);
                }
            }
        }
    }
    auto inClosure = [&](uint32_t from, uint32_t to) { return (closure[from][to / 64] >> (to % 64) & 1) != 0; };

    // Page ownership and the chain walk.
    uint64_t chainPages = 0, pagesGlobal = 0, pagesOne = 0, pagesMany = 0, pagesInExcluded = 0;
    std::map<std::string, uint64_t> hazardBySection;
    std::map<uint32_t, uint64_t> hazardBySource;
    std::map<uint32_t, std::set<uint64_t>> hazardTargetPages;   // per source image: pages (global index) its hazard slots point into
    std::map<uint32_t, std::set<uint32_t>> hazardTargetImages;
    std::map<std::pair<uint32_t, uint32_t>, uint64_t> hazards;     // (source image, target image) -> slots
    std::vector<std::set<uint64_t>> pagesOfImage(gImages.size());  // chain pages (global index) owned by each image
    std::set<uint64_t> globalPages;
    Counters c;
    // Pass 1: who owns each chain page (an image owns a page when one of its data segments overlaps it).
    std::unordered_map<uint64_t, std::vector<uint32_t>> ownersOfPage;
    for (const Mapping& m : gMappings) {
        if ( m.info.slideInfoFileSize == 0 )
            continue;
        for (uint32_t page = 0; page != m.pageCount; ++page) {
            if ( pageStartOf(m, page) == DYLD_CACHE_SLIDE_V5_PAGE_ATTR_NO_REBASE )
                continue;
            ++chainPages;
            const uint64_t pageAddr = m.info.address + (uint64_t)page * m.pageSize;
            const uint64_t pageEnd = pageAddr + m.pageSize;
            std::set<uint32_t> owners;
            bool excluded = overlapsLinkedit(pageAddr, pageEnd);
            auto it = std::upper_bound(gSegs.begin(), gSegs.end(), pageAddr, [](uint64_t a, const Seg& s) { return a < s.start; });
            if ( it != gSegs.begin() )
                --it;
            for (; it != gSegs.end() && it->start < pageEnd; ++it) {
                if ( it->end <= pageAddr )
                    continue;
                if ( it->kind == Kind::Data )
                    owners.insert(it->image);
                else
                    excluded = true;
            }
            const uint64_t globalPage = pageAddr / m.pageSize;
            if ( excluded )
                ++pagesInExcluded;
            if ( owners.empty() ) {
                ++pagesGlobal;
                globalPages.insert(globalPage);
            }
            else if ( owners.size() == 1 )
                ++pagesOne;
            else
                ++pagesMany;
            for (uint32_t o : owners)
                pagesOfImage[o].insert(globalPage);
            ownersOfPage[globalPage].assign(owners.begin(), owners.end());
        }
    }

    // A page that an image of the source's closure also owns is rebased when that image loads, so a pointer into it is not a hazard.
    auto ownedByClosure = [&](uint32_t source, uint64_t globalPage) {
        auto owners = ownersOfPage.find(globalPage);
        if ( owners == ownersOfPage.end() )
            return false;
        for (uint32_t o : owners->second)
            if ( inClosure(source, o) )
                return true;
        return false;
    };

    // Pass 2: walk every chain.
    for (const Mapping& m : gMappings) {
        if ( m.info.slideInfoFileSize == 0 )
            continue;
        for (uint32_t page = 0; page != m.pageCount; ++page) {
            const uint16_t start = pageStartOf(m, page);
            if ( start == DYLD_CACHE_SLIDE_V5_PAGE_ATTR_NO_REBASE )
                continue;
            const uint64_t pageAddr = m.info.address + (uint64_t)page * m.pageSize;
            // walk the chain
            const uint8_t* pageBytes = gFiles[m.file].base + m.info.fileOffset + (uint64_t)page * m.pageSize;
            uint64_t offset = start;
            for (;;) {
                if ( (offset & 7) != 0 || offset + 8 > m.pageSize ) {
                    ++c.chainErrors;
                    break;
                }
                dyld_cache_slide_pointer5 p;
                memcpy(&p.raw, pageBytes + offset, 8);
                ++c.slots;
                c.authSlots += p.auth.auth;
                const uint64_t target = m.valueAdd + (p.auth.auth ? p.auth.runtimeOffset : p.regular.runtimeOffset);
                const uint64_t slotAddr = pageAddr + offset;
                const Seg* ownerSeg = segFor(slotAddr);
                const bool slotOwned = ownerSeg != nullptr && ownerSeg->kind == Kind::Data;
                const Seg* targetSeg = segFor(target);
                const bool targetMapped = mappingFor(target) != nullptr;
                if ( !targetMapped )
                    ++c.targetOutsideCache;
                if ( !slotOwned ) {
                    ++c.inGlobalPages;
                    if ( targetSeg != nullptr && targetSeg->kind == Kind::Data && pageHasChain(target) )
                        ++c.globalToData;
                }
                else {
                    const uint32_t s = ownerSeg->image;
                    if ( targetSeg == nullptr ) {
                        ++c.toOutside;
                        if ( pageHasChain(target) )
                            ++c.toOutsideChainPage;
                    }
                    else if ( targetSeg->image == s )
                        ++c.toSelf;
                    else if ( inClosure(s, targetSeg->image) )
                        ++c.toClosure;
                    else if ( targetSeg->kind != Kind::Data || !pageHasChain(target) )
                        ++c.escapeBenign;
                    else if ( ownedByClosure(s, target / m.pageSize) )
                        ++c.escapeSharedPage;
                    else {
                        ++c.escapeHazard;
                        ++hazards[{ s, targetSeg->image }];
                        ++hazardBySection[std::string(ownerSeg->name) + "," + sectionFor(slotAddr) + " -> " + targetSeg->name + "," + sectionFor(target)];
                        ++hazardBySource[s];
                        hazardTargetPages[s].insert(target / m.pageSize);
                        hazardTargetImages[s].insert(targetSeg->image);
                    }
                }
                if ( p.regular.next == 0 )
                    break;
                offset += (uint64_t)p.regular.next * 8;
            }
        }
    }

    printf("images=%zu segments(without LINKEDIT)=%zu linkedit-segments=%llu mappings=%zu duplicate-image-paths=%llu\n", gImages.size(), gSegs.size(),
           (unsigned long long)gLinkeditSegs, gMappings.size(), (unsigned long long)duplicatePaths);
    printf("dependencies: total=%llu unresolved-by-install-name=%llu\n", (unsigned long long)depsTotal, (unsigned long long)depsUnresolved);
    for (const std::string& u : unresolved)
        printf("  unresolved: %s\n", u.c_str());
    printf("chain pages=%llu: owned-by-no-image=%llu owned-by-one-image=%llu owned-by-several-images=%llu overlapping-an-excluded-segment=%llu\n",
           (unsigned long long)chainPages, (unsigned long long)pagesGlobal, (unsigned long long)pagesOne, (unsigned long long)pagesMany, (unsigned long long)pagesInExcluded);
    printf("slots=%llu (auth=%llu) chain-errors=%llu targets-outside-the-mappings=%llu\n", (unsigned long long)c.slots, (unsigned long long)c.authSlots,
           (unsigned long long)c.chainErrors, (unsigned long long)c.targetOutsideCache);
    printf("slots in pages owned by no image (the global pass) =%llu, of which pointing into some image's chain page=%llu\n", (unsigned long long)c.inGlobalPages,
           (unsigned long long)c.globalToData);
    printf("image-owned slots by target: self=%llu closure=%llu outside-every-image=%llu (into a chain page: %llu) escape-benign=%llu escape-page-shared-with-closure=%llu ESCAPE-HAZARD=%llu\n",
           (unsigned long long)c.toSelf, (unsigned long long)c.toClosure, (unsigned long long)c.toOutside, (unsigned long long)c.toOutsideChainPage,
           (unsigned long long)c.escapeBenign, (unsigned long long)c.escapeSharedPage, (unsigned long long)c.escapeHazard);
    printf("hazard pairs=%zu\n", hazards.size());
    std::vector<std::pair<uint64_t, std::pair<uint32_t, uint32_t>>> ranked;
    for (auto& h : hazards)
        ranked.push_back({ h.second, h.first });
    std::sort(ranked.rbegin(), ranked.rend());
    for (size_t i = 0; i < ranked.size() && i < hazardLines; ++i)
        printf("  hazard %llu slots: %s -> %s\n", (unsigned long long)ranked[i].first, gImages[ranked[i].second.first].path.c_str(),
               gImages[ranked[i].second.second].path.c_str());

    printf("hazard source images=%zu\n", hazardBySource.size());
    std::vector<std::pair<uint64_t, uint32_t>> bySource;
    for (auto& h : hazardBySource)
        bySource.push_back({ h.second, h.first });
    std::sort(bySource.rbegin(), bySource.rend());
    for (size_t i = 0; i < bySource.size() && i < hazardLines; ++i)
        printf("  source %llu slots -> %zu distinct pages of %zu images: %s\n", (unsigned long long)bySource[i].first, hazardTargetPages[bySource[i].second].size(),
               hazardTargetImages[bySource[i].second].size(), gImages[bySource[i].second].path.c_str());
    std::vector<std::pair<uint64_t, std::string>> bySection;
    for (auto& h : hazardBySection)
        bySection.push_back({ h.second, h.first });
    std::sort(bySection.rbegin(), bySection.rend());
    for (size_t i = 0; i < bySection.size() && i < hazardLines; ++i)
        printf("  section %llu slots: %s\n", (unsigned long long)bySection[i].first, bySection[i].second.c_str());

    for (const std::string& name : wanted) {
        auto it = byPath.find(name);
        if ( it == byPath.end() ) {
            printf("image %s: not in the cache\n", name.c_str());
            continue;
        }
        std::set<uint64_t> own, all;
        uint64_t closureImages = 0;
        for (uint32_t i = 0; i != gImages.size(); ++i) {
            if ( inClosure(it->second, i) ) {
                ++closureImages;
                all.insert(pagesOfImage[i].begin(), pagesOfImage[i].end());
            }
        }
        own = pagesOfImage[it->second];
        printf("image %s: own chain pages=%zu, global pages=%zu, closure images=%llu closure chain pages=%zu (+%zu global)\n", name.c_str(), own.size(),
               globalPages.size(), (unsigned long long)closureImages, all.size(), globalPages.size());
    }
    return (c.escapeHazard != 0 || c.chainErrors != 0) ? 1 : 0;
}
