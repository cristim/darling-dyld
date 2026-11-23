// Read-only reader of a split arm64e dyld shared cache (slide info v5) for the host scan tools: maps the main file and
// its sub-cache files, and parses the mappings, the slide info tables, the images and their segments, sections and
// dependencies. Nothing here writes to the cache or keeps cache bytes. Exits with status 2 on any structural doubt.
#pragma once
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <set>
#include <string>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

#include "dyld_cache_format.h"

namespace splitcache {


constexpr uint32_t kMhMagic64 = 0xfeedfacf;
constexpr uint32_t kLcSegment64 = 0x19;
constexpr uint32_t kLcLoadDylib = 0xc;
constexpr uint32_t kLcIdDylib = 0xd;
constexpr uint32_t kLcLoadWeakDylib = 0x80000018;
constexpr uint32_t kLcReexportDylib = 0x8000001f;
constexpr uint32_t kLcLoadUpwardDylib = 0x80000023;
constexpr uint32_t kMaxSubCaches = 64;
constexpr uint32_t kMaxImages = 16384;   // the closure table is images^2 / 8 bytes

[[noreturn]] inline void fail(const char* what, const char* detail = "")
{
    fprintf(stderr, "cache-closure-scan: %s %s\n", what, detail);
    exit(2);
}

struct File {
    const uint8_t* base = nullptr;
    uint64_t       size = 0;
};

struct Mapping {
    dyld_cache_mapping_and_slide_info info;
    int                               file;
    // slide info v5 of this mapping, valid when info.slideInfoFileSize != 0
    uint32_t         pageSize = 0;
    uint64_t         valueAdd = 0;
    uint32_t         pageCount = 0;
    const uint8_t*   pageStarts = nullptr;   // page_starts[], not necessarily 2-byte aligned in the file
};

enum class Kind { Text, Linkedit, ObjcRo, Data };

struct Seg {
    uint64_t start, end;
    uint32_t image;
    Kind     kind;
    char     name[17];
};

struct Section {
    uint64_t start, end;
    char     name[17];
};

struct Image {
    std::string              path;
    uint64_t                 address = 0;
    std::vector<std::string> deps;
    std::vector<uint32_t>    depIndex;
};

inline std::vector<File> gFiles;
inline std::vector<Mapping> gMappings;
inline std::vector<Seg> gSegs;       // sorted by start; __LINKEDIT is left out (every image points at the same shared region)
inline std::vector<Section> gSections;   // of Data segments, sorted by start
inline uint64_t gLinkeditSegs = 0;
inline std::vector<std::pair<uint64_t, uint64_t>> gLinkeditRanges;   // [start, end), sorted and unique
inline uint32_t gSlidePageSize = 0;
inline std::vector<Image> gImages;

inline File mapFile(const std::string& path)
{
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if ( fd < 0 )
        fail("cannot open", path.c_str());
    struct stat st;
    if ( ::fstat(fd, &st) != 0 )
        fail("cannot stat", path.c_str());
    void* p = ::mmap(nullptr, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    ::close(fd);
    if ( p == MAP_FAILED )
        fail("cannot mmap", path.c_str());
    return { (const uint8_t*)p, (uint64_t)st.st_size };
}

inline bool contains(uint64_t start, uint64_t length, uint64_t address, uint64_t size)
{
    return length <= UINT64_MAX - start && address >= start && address - start <= length && size <= length - (address - start);
}

inline const Mapping* mappingFor(uint64_t address)
{
    for (const Mapping& m : gMappings)
        if ( address >= m.info.address && address - m.info.address < m.info.size )
            return &m;
    return nullptr;
}

// Pointer to the cache bytes at a cache address, or null when the range is not inside one mapping and its file.
inline const uint8_t* bytesAt(uint64_t address, uint64_t size)
{
    const Mapping* m = mappingFor(address);
    if ( m == nullptr || !contains(m->info.address, m->info.size, address, size) )
        return nullptr;
    const uint64_t fileOffset = m->info.fileOffset + (address - m->info.address);
    if ( !contains(0, gFiles[m->file].size, fileOffset, size) )
        return nullptr;
    return gFiles[m->file].base + fileOffset;
}

inline const Seg* segFor(uint64_t address)
{
    auto it = std::upper_bound(gSegs.begin(), gSegs.end(), address, [](uint64_t a, const Seg& s) { return a < s.start; });
    if ( it == gSegs.begin() )
        return nullptr;
    --it;
    return (address < it->end) ? &*it : nullptr;
}

inline uint16_t pageStartOf(const Mapping& m, uint64_t page)
{
    uint16_t start;
    memcpy(&start, m.pageStarts + page * sizeof(uint16_t), sizeof(start));
    return start;
}

inline bool pageHasChain(uint64_t address)
{
    const Mapping* m = mappingFor(address);
    if ( m == nullptr || m->info.slideInfoFileSize == 0 )
        return false;
    const uint64_t page = (address - m->info.address) / m->pageSize;
    return page < m->pageCount && pageStartOf(*m, page) != DYLD_CACHE_SLIDE_V5_PAGE_ATTR_NO_REBASE;
}

inline Kind kindOf(const char* segname)
{
    if ( strncmp(segname, "__TEXT", 16) == 0 )
        return Kind::Text;
    if ( strncmp(segname, "__LINKEDIT", 16) == 0 )
        return Kind::Linkedit;
    if ( strncmp(segname, "__OBJC_RO", 16) == 0 )
        return Kind::ObjcRo;
    return Kind::Data;
}

inline void loadCache(const std::string& dir)
{
    const std::string mainPath = dir + "/dyld_shared_cache_arm64e";
    gFiles.push_back(mapFile(mainPath));
    dyld_cache_header header;
    if ( gFiles[0].size < sizeof(header) )
        fail("main file too small");
    memcpy(&header, gFiles[0].base, sizeof(header));
    if ( strncmp(header.magic, "dyld_v1", 7) != 0 || !dyld_cache_header_is_split(header) )
        fail("main file is not a split dyld cache");

    if ( header.subCacheArrayCount > kMaxSubCaches )
        fail("too many sub-cache files");
    if ( header.imagesCountSplit > kMaxImages )
        fail("too many images");
    std::vector<std::pair<int, dyld_cache_header>> headers = { { 0, header } };
    for (uint32_t i = 0; i != header.subCacheArrayCount; ++i) {
        dyld_subcache_entry entry;
        const uint64_t at = header.subCacheArrayOffset + (uint64_t)i * sizeof(entry);
        if ( !contains(0, gFiles[0].size, at, sizeof(entry)) )
            fail("sub-cache table outside the main file");
        memcpy(&entry, gFiles[0].base + at, sizeof(entry));
        const size_t suffixLength = strnlen(entry.fileSuffix, sizeof(entry.fileSuffix));
        if ( suffixLength == 0 || suffixLength == sizeof(entry.fileSuffix) || memchr(entry.fileSuffix, '/', suffixLength) != nullptr )
            fail("sub-cache file suffix is invalid");
        gFiles.push_back(mapFile(mainPath + std::string(entry.fileSuffix, suffixLength)));
        dyld_cache_header sub;
        if ( gFiles.back().size < sizeof(sub) )
            fail("sub-cache file too small");
        memcpy(&sub, gFiles.back().base, sizeof(sub));
        if ( memcmp(sub.uuid, entry.uuid, sizeof(entry.uuid)) != 0 )
            fail("sub-cache uuid does not match the main file");
        headers.push_back({ (int)gFiles.size() - 1, sub });
    }

    for (auto& h : headers) {
        const File& f = gFiles[h.first];
        for (uint32_t i = 0; i != h.second.mappingWithSlideCount; ++i) {
            Mapping m;
            const uint64_t at = h.second.mappingWithSlideOffset + (uint64_t)i * sizeof(m.info);
            if ( !contains(0, f.size, at, sizeof(m.info)) )
                fail("mapping table outside its file");
            memcpy(&m.info, f.base + at, sizeof(m.info));
            m.file = h.first;
            if ( m.info.size > UINT64_MAX - m.info.address )
                fail("mapping address range wraps");
            if ( !contains(0, f.size, m.info.fileOffset, m.info.size) )
                fail("mapping outside its file");
            if ( m.info.slideInfoFileSize != 0 ) {
                if ( !contains(0, f.size, m.info.slideInfoFileOffset, m.info.slideInfoFileSize) || m.info.slideInfoFileSize < sizeof(dyld_cache_slide_info5) )
                    fail("slide info outside its file");
                const uint8_t* si = f.base + m.info.slideInfoFileOffset;
                dyld_cache_slide_info5 sh;
                memcpy(&sh, si, sizeof(sh));
                if ( sh.version != 5 || sh.page_size == 0 || (sh.page_size & (sh.page_size - 1)) != 0 )
                    fail("unsupported slide info");
                if ( sh.page_starts_count > (m.info.slideInfoFileSize - sizeof(sh)) / sizeof(uint16_t) || (uint64_t)sh.page_starts_count * sh.page_size > m.info.size )
                    fail("slide info page table exceeds its mapping");
                if ( gSlidePageSize != 0 && gSlidePageSize != sh.page_size )
                    fail("mappings use different slide page sizes");
                gSlidePageSize = sh.page_size;
                if ( m.info.address % sh.page_size != 0 || m.info.fileOffset % sh.page_size != 0 )
                    fail("slid mapping is not aligned to its slide page size");
                m.pageSize = sh.page_size;
                m.valueAdd = sh.value_add;
                m.pageCount = sh.page_starts_count;
                m.pageStarts = si + offsetof(dyld_cache_slide_info5, page_starts);
            }
            gMappings.push_back(m);
        }
    }

    for (size_t i = 0; i != gMappings.size(); ++i)
        for (size_t j = i + 1; j != gMappings.size(); ++j)
            if ( gMappings[i].info.address < gMappings[j].info.address + gMappings[j].info.size
              && gMappings[j].info.address < gMappings[i].info.address + gMappings[i].info.size )
                fail("mappings overlap");

    // Images: the table lives in the main file; each header is read through the mapping that holds it.
    for (uint32_t i = 0; i != header.imagesCountSplit; ++i) {
        dyld_cache_image_info info;
        const uint64_t at = header.imagesOffsetSplit + (uint64_t)i * sizeof(info);
        if ( !contains(0, gFiles[0].size, at, sizeof(info)) )
            fail("image table outside the main file");
        memcpy(&info, gFiles[0].base + at, sizeof(info));
        Image image;
        image.address = info.address;
        if ( info.pathFileOffset >= gFiles[0].size )
            fail("image path outside the main file");
        const size_t pathLength = strnlen((const char*)gFiles[0].base + info.pathFileOffset, gFiles[0].size - info.pathFileOffset);
        if ( pathLength == gFiles[0].size - info.pathFileOffset )
            fail("image path is not terminated inside the main file");
        image.path.assign((const char*)gFiles[0].base + info.pathFileOffset, pathLength);
        const uint8_t* mh = bytesAt(info.address, 32);
        if ( mh == nullptr )
            fail("image header outside the mappings", image.path.c_str());
        uint32_t magic, ncmds, sizeofcmds;
        memcpy(&magic, mh, 4);
        memcpy(&ncmds, mh + 16, 4);
        memcpy(&sizeofcmds, mh + 20, 4);
        if ( magic != kMhMagic64 )
            fail("image has no 64-bit Mach-O header", image.path.c_str());
        const uint8_t* cmds = bytesAt(info.address + 32, sizeofcmds);
        if ( cmds == nullptr )
            fail("image load commands outside the mappings", image.path.c_str());
        uint32_t off = 0;
        for (uint32_t c = 0; c != ncmds; ++c) {
            if ( (uint64_t)off + 8 > sizeofcmds )
                fail("load command overruns", image.path.c_str());
            uint32_t cmd, cmdsize;
            memcpy(&cmd, cmds + off, 4);
            memcpy(&cmdsize, cmds + off + 4, 4);
            if ( cmdsize < 8 || (uint64_t)cmdsize > (uint64_t)sizeofcmds - off )
                fail("load command overruns", image.path.c_str());
            if ( cmd == kLcSegment64 ) {
                if ( cmdsize < 72 )
                    fail("segment command is too small", image.path.c_str());
                char name[17] = {};
                memcpy(name, cmds + off + 8, 16);
                uint64_t vmaddr, vmsize;
                memcpy(&vmaddr, cmds + off + 24, 8);
                memcpy(&vmsize, cmds + off + 32, 8);
                if ( vmsize > UINT64_MAX - vmaddr )
                    fail("segment address range wraps", image.path.c_str());
                const Kind kind = kindOf(name);
                if ( kind == Kind::Linkedit ) {
                    ++gLinkeditSegs;
                    if ( vmsize != 0 )
                        gLinkeditRanges.push_back({ vmaddr, vmaddr + vmsize });
                }
                else if ( vmsize != 0 ) {
                    Seg seg = { vmaddr, vmaddr + vmsize, i, kind, {} };
                    memcpy(seg.name, name, sizeof(name));
                    gSegs.push_back(seg);
                }
                uint32_t nsects;
                memcpy(&nsects, cmds + off + 64, 4);
                if ( (uint64_t)cmdsize < 72 + (uint64_t)nsects * 80 )
                    fail("segment command is too small for its sections", image.path.c_str());
                if ( kind == Kind::Data ) {
                    for (uint32_t k = 0; k != nsects; ++k) {
                        const uint8_t* sect = cmds + off + 72 + (uint64_t)k * 80;
                        Section section = {};
                        memcpy(section.name, sect, 16);
                        uint64_t addr, size;
                        memcpy(&addr, sect + 32, 8);
                        memcpy(&size, sect + 40, 8);
                        if ( size > UINT64_MAX - addr )
                            fail("section address range wraps", image.path.c_str());
                        section.start = addr;
                        section.end = addr + size;
                        if ( size != 0 )
                            gSections.push_back(section);
                    }
                }
            }
            else if ( cmd == kLcLoadDylib || cmd == kLcLoadWeakDylib || cmd == kLcReexportDylib || cmd == kLcLoadUpwardDylib || cmd == kLcIdDylib ) {
                if ( cmdsize < 24 )
                    fail("dylib command is too small", image.path.c_str());
                uint32_t nameOff;
                memcpy(&nameOff, cmds + off + 8, 4);
                if ( nameOff < 24 || nameOff >= cmdsize )
                    fail("dylib name outside its command", image.path.c_str());
                const char* n = (const char*)cmds + off + nameOff;
                const size_t len = strnlen(n, cmdsize - nameOff);
                if ( len == cmdsize - nameOff )
                    fail("dylib name not terminated", image.path.c_str());
                if ( cmd != kLcIdDylib )
                    image.deps.push_back(std::string(n, len));
            }
            off += cmdsize;
        }
        gImages.push_back(std::move(image));
    }
    std::sort(gSegs.begin(), gSegs.end(), [](const Seg& a, const Seg& b) { return a.start < b.start; });
    std::sort(gSections.begin(), gSections.end(), [](const Section& a, const Section& b) { return a.start < b.start; });
    std::sort(gLinkeditRanges.begin(), gLinkeditRanges.end());
    gLinkeditRanges.erase(std::unique(gLinkeditRanges.begin(), gLinkeditRanges.end()), gLinkeditRanges.end());
    // Ownership lookups binary-search the segments, which is only right when no two overlap.
    for (size_t i = 1; i < gSegs.size(); ++i)
        if ( gSegs[i].start < gSegs[i - 1].end )
            fail("segments of the images overlap");
}

inline bool overlapsLinkedit(uint64_t start, uint64_t end)
{
    for (const auto& r : gLinkeditRanges)
        if ( r.first < end && start < r.second )
            return true;
    return false;
}

inline const char* sectionFor(uint64_t address)
{
    auto it = std::upper_bound(gSections.begin(), gSections.end(), address, [](uint64_t a, const Section& s) { return a < s.start; });
    if ( it == gSections.begin() )
        return "(no section)";
    --it;
    return (address < it->end) ? it->name : "(no section)";
}

}  // namespace splitcache
