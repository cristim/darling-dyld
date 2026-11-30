# Lazy slide of a real split dyld cache (mapSplitCachePrivate with kSplitCacheSlideLazy + slideSplitCacheImagePages),
# checked against an independent reading of the cache files (pread of the slide info and of the images' load commands
# through the mapped headers; none of the mapper's helpers are used). Opt-in like tests/real-cache-check.rb: it reads
# the cache you point it at and the process peaks at about 1 GB, so it is skipped unless DYLD_REAL_CACHE_DIR is set.
# Needs a PAC-capable arm64 Linux host (the mapper signs in this process).
#
#   DYLD_REAL_CACHE_DIR    directory holding dyld_shared_cache_arm64e and its sub-cache files
#   DYLD_REAL_CACHE_SMALL  install name of a small image (default /usr/lib/libz.1.dylib)
#   DYLD_REAL_CACHE_ROOT   install name whose dependency closure is slid (default /usr/lib/libSystem.B.dylib)
#
# Proves, on the real cache, with counts only (no cache bytes are printed):
#  1. at map time exactly the chain pages owned by no image, plus the pages holding a GOT slot of the patch info (which
#     the override writes whoever owns the page), are processed; every other chain page still equals its file;
#  2. sliding the small image processes exactly its own chain pages not done yet; every other chain page still equals the file;
#  3. sliding the closure of the root image processes exactly the chain pages of its images not done yet, and a second
#     slide of the same images processes none;
#  4. the GOT slots are read from the patch info tables here, not through the mapper;
#  5. the pages processed so far equal, byte for byte, what the eager mapper makes of the same files in the same process.
#
# Usage: DYLD_REAL_CACHE_DIR=... ruby tests/real-cache-lazy-check.rb [checkout]
require 'tmpdir'
require 'open3'
root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
dir_env = ENV['DYLD_REAL_CACHE_DIR']
main_file = dir_env && File.join(dir_env, 'dyld_shared_cache_arm64e')
unless main_file && File.file?(main_file)
  puts 'SKIP real-cache-lazy-check: set DYLD_REAL_CACHE_DIR to a directory containing dyld_shared_cache_arm64e'
  exit 0
end
require_relative 'split-cache-harness'

BODY = <<~'CPP'
  #include <map>
  #include <algorithm>

  static uint64_t le64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
  static uint32_t le32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
  static void preadall(int fd, void *buf, size_t n, uint64_t off) {
    size_t d = 0; while (d < n) { ssize_t r = pread(fd, (char *)buf + d, n - d, off + d); assert(r > 0); d += (size_t)r; }
  }

  struct Chain { uint64_t address, fileOffset; uint32_t size; size_t file; };   // one chain page of the cache
  struct Seg { uint64_t start, end; uint32_t image; };
  struct Img { std::string path; uint64_t address; std::vector<std::string> deps; };

  static std::vector<int> gFds;
  static std::vector<Chain> gChains;

  // Chain pages (by index into gChains) whose current bytes differ from their file, outside `processed`.
  static uint64_t unprocessedDiffer(const std::set<size_t> &processed) {
    uint64_t differ = 0; std::vector<uint8_t> page;
    for (size_t i = 0; i < gChains.size(); ++i) {
      if (processed.count(i)) continue;
      const Chain &c = gChains[i]; page.resize(c.size);
      preadall(gFds[c.file], page.data(), c.size, c.fileOffset);
      differ += memcmp((const void *)c.address, page.data(), c.size) != 0;
    }
    return differ;
  }

  int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    assert(argc == 4);
    const std::string mainPath = argv[1], smallName = argv[2], rootName = argv[3];

    SharedCacheLoadInfo lazy = {}; SplitCacheMapStats mapStats = {};
    if (!mapSplitCachePrivate(mainPath.c_str(), false, &lazy, &mapStats, kSplitCacheAuthSign, kSplitCacheSlideLazy)) {
      printf("RESULT error: %s\n", lazy.errorMessage ? lazy.errorMessage : "(none)");
      return 1;
    }

    // --- the cache files, their chain pages and their images, read independently of the mapper ---
    std::vector<std::string> paths; paths.push_back(mainPath);
    int mfd = ::open(mainPath.c_str(), O_RDONLY); assert(mfd >= 0);
    uint8_t hdr[0x400]; preadall(mfd, hdr, sizeof hdr, 0);
    uint32_t subOffset = le32(hdr + 0x188), subCount = le32(hdr + 0x18c);
    for (uint32_t i = 0; i < subCount; ++i) {
      uint8_t e[56]; preadall(mfd, e, 56, subOffset + (uint64_t)i * 56);
      char suffix[33] = {0}; memcpy(suffix, e + 24, 32); paths.push_back(mainPath + suffix);
    }
    const uint64_t regionStart = le64(hdr + 0xe0), regionSize = le64(hdr + 0xe8);
    uint32_t pageSize = 0;
    for (size_t f = 0; f < paths.size(); ++f) {
      int fd = ::open(paths[f].c_str(), O_RDONLY); assert(fd >= 0); gFds.push_back(fd);
      uint8_t h[0x200]; preadall(fd, h, sizeof h, 0);
      uint32_t tableOffset = le32(h + 0x138), tableCount = le32(h + 0x13c);
      for (uint32_t m = 0; m < tableCount; ++m) {
        uint8_t e[56]; preadall(fd, e, 56, tableOffset + (uint64_t)m * 56);
        uint64_t addr = le64(e), size = le64(e + 8), fileOffset = le64(e + 16), slideOffset = le64(e + 24), slideSize = le64(e + 32);
        if (!slideSize) continue;
        std::vector<uint8_t> si(slideSize); preadall(fd, si.data(), slideSize, slideOffset);
        assert(le32(si.data()) == 5);
        uint32_t ps = le32(si.data() + 4), pageCount = le32(si.data() + 8);
        assert(pageSize == 0 || pageSize == ps); pageSize = ps;
        for (uint32_t i = 0; i < pageCount; ++i) {
          uint16_t start; memcpy(&start, si.data() + 24 + 2 * i, 2);
          if (start == 0xFFFF) continue;
          assert((uint64_t)(i + 1) * ps <= size);
          gChains.push_back({addr + (uint64_t)i * ps, fileOffset + (uint64_t)i * ps, ps, f});
        }
      }
    }
    std::map<uint64_t, size_t> chainAt; for (size_t i = 0; i < gChains.size(); ++i) chainAt[gChains[i].address] = i;

    std::vector<Img> images; std::vector<Seg> segs;
    uint32_t imagesOffset = le32(hdr + 0x1c0), imagesCount = le32(hdr + 0x1c4);
    for (uint32_t i = 0; i < imagesCount; ++i) {
      uint8_t info[32]; preadall(mfd, info, sizeof info, imagesOffset + (uint64_t)i * 32);
      char path[1024] = {0}; preadall(mfd, path, sizeof path - 1, le32(info + 24));
      Img img; img.path = path; img.address = le64(info);
      const uint8_t *header = (const uint8_t *)img.address; assert(le32(header) == 0xFEEDFACF);
      uint32_t ncmds = le32(header + 16), sizeofcmds = le32(header + 20);
      assert(sizeofcmds <= 0x100000 && img.address >= regionStart && img.address + 32 + sizeofcmds <= regionStart + regionSize);
      const uint8_t *cmd = header + 32, *cmdsEnd = cmd + sizeofcmds;
      for (uint32_t c = 0; c < ncmds; ++c) {
        assert(cmd + 8 <= cmdsEnd); uint32_t id = le32(cmd), size = le32(cmd + 4); assert(size >= 8 && cmd + size <= cmdsEnd);
        if (id == 0x19 && size >= 72 && le64(cmd + 32)) segs.push_back({le64(cmd + 24), le64(cmd + 24) + le64(cmd + 32), i});
        if (id == 0xC || id == 0x80000018 || id == 0x8000001F || id == 0x80000023) {
          uint32_t off = le32(cmd + 8); assert(off < size);
          img.deps.push_back(std::string((const char *)cmd + off, strnlen((const char *)cmd + off, size - off)));
        }
        cmd += size;
      }
      images.push_back(img);
    }
    std::sort(segs.begin(), segs.end(), [](const Seg &a, const Seg &b) { return a.start < b.start; });

    // an image owns a chain page when one of its segments overlaps it; a page no image overlaps is global
    std::vector<std::set<size_t>> own(images.size()); std::set<size_t> global;
    for (size_t i = 0; i < gChains.size(); ++i) {
      const uint64_t a = gChains[i].address, e = a + gChains[i].size; bool owned = false;
      auto it = std::upper_bound(segs.begin(), segs.end(), a, [](uint64_t x, const Seg &s) { return x < s.start; });
      if (it != segs.begin()) --it;
      for (; it != segs.end() && it->start < e; ++it) if (it->end > a) { own[it->image].insert(i); owned = true; }
      if (!owned) global.insert(i);
    }
    std::map<std::string, uint32_t> byPath; for (uint32_t i = 0; i < images.size(); ++i) byPath[images[i].path] = i;
    assert(byPath.count(smallName) && byPath.count(rootName));
    const uint32_t small = byPath[smallName], rootImage = byPath[rootName];
    std::set<uint32_t> closure = {rootImage}; std::vector<uint32_t> stack = {rootImage};
    while (!stack.empty()) {
      uint32_t at = stack.back(); stack.pop_back();
      for (const std::string &d : images[at].deps) { auto f = byPath.find(d); if (f != byPath.end() && closure.insert(f->second).second) stack.push_back(f->second); }
    }
    std::set<size_t> closurePages; for (uint32_t i : closure) closurePages.insert(own[i].begin(), own[i].end());
    printf("independent: chain pages=%zu global=%zu images=%zu | %s own=%zu | %s closure images=%zu closure chain pages=%zu\n", gChains.size(), global.size(),
           images.size(), smallName.c_str(), own[small].size(), rootName.c_str(), closure.size(), closurePages.size());
    assert(gChains.size() == 23263 || getenv("DYLD_REAL_CACHE_ANY_BUILD"));   // the scan's numbers are of one cache build

    // --- the pages of the GOT slots the override writes (read from the patch info tables, not through the mapper) ---
    std::set<size_t> gotPages;
    const DyldSharedCache *cache = lazy.loadAddress;
    if (!cache->hasPatchInfoV4()) printf("patch info v4: absent, GOT locations not checked\n");
    else {
      const uint64_t info = cache->header.patchInfoAddr;
      auto arrayAt = [&](unsigned n) { return le64((const uint8_t *)(info + 8 + 16 * n)); };
      auto arrayCount = [&](unsigned n) { return le64((const uint8_t *)(info + 8 + 16 * n + 8)); };
      const uint64_t gotClients = arrayAt(6), gotExports = arrayAt(7), gotLocs = arrayAt(8);
      uint64_t slots = 0, inChainPage = 0;
      for (uint32_t image = 0; image < arrayCount(6); ++image) {
        const uint8_t *g = (const uint8_t *)(gotClients + 8ull * image);
        for (uint64_t k = le32(g); k < (uint64_t)le32(g) + le32(g + 4); ++k) {
          const uint8_t *e = (const uint8_t *)(gotExports + 12 * k);
          for (uint64_t l = le32(e + 4); l < (uint64_t)le32(e + 4) + le32(e + 8); ++l) {
            const uint8_t *loc = (const uint8_t *)(gotLocs + 16 * l);
            const uint64_t address = regionStart + ((uint64_t)le32(loc + 4) << 32 | le32(loc)); ++slots;
            auto it = chainAt.upper_bound(address);
            if (it != chainAt.begin()) { --it; if (address < it->first + gChains[it->second].size) { gotPages.insert(it->second); ++inChainPage; } }
          }
        }
      }
      size_t ownedGot = 0; for (size_t p : gotPages) ownedGot += !global.count(p);
      printf("GOT locations of the override: slots=%llu in chain pages=%llu, pages=%zu of which owned by an image=%zu\n", (unsigned long long)slots,
             (unsigned long long)inChainPage, gotPages.size(), ownedGot);
      assert(slots > 0 && ownedGot > 0);   // a cache without such pages would not test the rule
    }

    // --- 1. map time: the global pages and the pages of GOT slots are processed, nothing else ---
    std::set<size_t> processed = global; processed.insert(gotPages.begin(), gotPages.end());
    printf("lazy map: pagesWithChains=%llu (global %zu + GOT pages owned by an image)\n", (unsigned long long)mapStats.pagesWithChains, global.size());
    assert(mapStats.pagesWithChains == processed.size());
    uint64_t differ = unprocessedDiffer(processed);
    printf("after map: unprocessed pages that differ from their file=%llu (must be 0)\n", (unsigned long long)differ);
    assert(differ == 0);
    const size_t mapTimePages = processed.size();

    // --- 2. the small image ---
    auto slide = [&](uint32_t image) {
      SplitCacheMapStats s; memset(&s, 0xAA, sizeof s);
      const char *error = slideSplitCacheImagePages(lazy, (const mach_header *)images[image].address, &s);
      if (error) printf("slide %s failed: %s\n", images[image].path.c_str(), error);
      assert(error == nullptr); return s.pagesWithChains;
    };
    const uint64_t smallSlid = slide(small);
    size_t smallNew = 0; for (size_t p : own[small]) smallNew += !processed.count(p);
    processed.insert(own[small].begin(), own[small].end());
    differ = unprocessedDiffer(processed);
    printf("slide %s: pages=%llu (own %zu, %zu not processed at map time) processed in all=%zu; unprocessed pages that differ from their file=%llu (must be 0)\n",
           smallName.c_str(), (unsigned long long)smallSlid, own[small].size(), smallNew, processed.size(), (unsigned long long)differ);
    assert(smallSlid == smallNew && differ == 0 && processed.size() == mapTimePages + smallNew);
    assert(slide(small) == 0);

    // --- 3. the closure of the root image ---
    uint64_t closureSlid = 0;
    for (uint32_t i : closure) closureSlid += slide(i);
    uint64_t expectNew = 0; for (size_t p : closurePages) expectNew += !processed.count(p);
    processed.insert(closurePages.begin(), closurePages.end());
    differ = unprocessedDiffer(processed);
    printf("slide closure of %s: images=%zu new pages=%llu (expected %llu) processed in all=%zu; unprocessed pages that differ from their file=%llu (must be 0)\n",
           rootName.c_str(), closure.size(), (unsigned long long)closureSlid, (unsigned long long)expectNew, processed.size(), (unsigned long long)differ);
    assert(closureSlid == expectNew && differ == 0);
    uint64_t again = 0; for (uint32_t i : closure) again += slide(i);
    assert(again == 0);

    // --- 5. the processed pages equal what the eager mapper makes in this process ---
    std::vector<size_t> order(processed.begin(), processed.end());
    std::vector<uint8_t> snapshot(order.size() * (size_t)pageSize);
    for (size_t k = 0; k < order.size(); ++k) memcpy(snapshot.data() + k * pageSize, (const void *)gChains[order[k]].address, pageSize);
    assert(munmap((void *)regionStart, regionSize) == 0);
    SharedCacheLoadInfo eager = {}; SplitCacheMapStats eagerStats = {};
    if (!mapSplitCachePrivate(mainPath.c_str(), false, &eager, &eagerStats, kSplitCacheAuthSign, kSplitCacheSlideEager)) {
      printf("RESULT error: eager map: %s\n", eager.errorMessage ? eager.errorMessage : "(none)"); return 1;
    }
    uint64_t unequal = 0;
    for (size_t k = 0; k < order.size(); ++k) unequal += memcmp(snapshot.data() + k * pageSize, (const void *)gChains[order[k]].address, pageSize) != 0;
    printf("eager map: pagesWithChains=%llu; lazily processed pages=%zu, unequal to the eager result=%llu (must be 0)\n",
           (unsigned long long)eagerStats.pagesWithChains, order.size(), (unsigned long long)unequal);
    assert(eagerStats.pagesWithChains == gChains.size() && unequal == 0);
    printf("RESULT ok\n");
    return 0;
  }
CPP

Dir.mktmpdir('real-cache-lazy-check-') do |dir|
  File.write("#{dir}/test.cpp", SplitCacheHarness.prefix(root) + "\n" + BODY)
  failed_build = SplitCacheHarness.compile(root, dir)
  abort failed_build if failed_build
  small = ENV['DYLD_REAL_CACHE_SMALL'].to_s.empty? ? '/usr/lib/libz.1.dylib' : ENV['DYLD_REAL_CACHE_SMALL']
  root_image = ENV['DYLD_REAL_CACHE_ROOT'].to_s.empty? ? '/usr/lib/libSystem.B.dylib' : ENV['DYLD_REAL_CACHE_ROOT']
  out, st = Open3.capture2e("#{dir}/test", main_file, small, root_image)
  puts out
  abort 'real-cache lazy check failed' unless st.success? && out.include?('RESULT ok')
  puts 'PASS real cache: lazy map processes only the global pages, each image slide only its own pages, the rest stays on disk, and the result equals the eager mapper'
end
