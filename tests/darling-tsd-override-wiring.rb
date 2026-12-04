# How dyld2.cpp drives translateSplitCacheTSDReads() and how DyldSharedCache::getIndexedImageEntry/Path bounds-check
# cache image indices. Extracts the real functions from src/dyld2.cpp and dyld3/shared-cache/DyldSharedCache.cpp, checks
# call-site wiring in notifyBatch() / link() / ImageLoader::link(), compiles against small stubs, and verifies:
# - pure-Darling processes with no inSharedCache() image in sAllImages skip translateSplitCacheTSD completely
# - processes with a split-cache image translate both inSharedCache() images and sDiskOverridesOfCacheImages entries
# - repeated link() passes are idempotent and do not double-log
# - out-of-bounds cacheImageIndex or null mhInCache (including record.image == nullptr or path == nullptr) halts cleanly
# - DyldSharedCache::getIndexedImageEntry/Path return nullptr on invalid offsets, out-of-range index, or below-mapping address
# Usage: ruby tests/darling-tsd-override-wiring.rb [checkout]
require 'tmpdir'
require 'open3'

root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
dyld2 = File.read("#{root}/src/dyld2.cpp")
dyld2_h = File.read("#{root}/src/dyld2.h")
cache_cpp = File.read("#{root}/dyld3/shared-cache/DyldSharedCache.cpp")
loader = File.read("#{root}/src/ImageLoader.cpp")

tsd_block = dyld2[/^#if defined\(DARLING\) && defined\(__arm64__\)\n\/\/ Cache code reads its thread pointer.*?^static void translateSplitCacheTSDReads\(\).*?^\}\n(?=#endif)/m] or abort 'translateSplitCacheTSDReads block missing'
abort 'translateSplitCacheTSDReads calls a libc printf-family function' if tsd_block =~ /\bv?(?:f|s|sn|as|d)?printf\s*\(/
record_struct = dyld2_h[/^\tstruct DiskOverrideOfCacheImage \{.*?^\t\};/m] or abort 'DiskOverrideOfCacheImage missing'

notify_fn = dyld2[/^static void notifyBatch\(dyld_image_states state, bool preflightOnly\)\n\{.*?^\}/m] or abort 'notifyBatch missing'
link_fn = dyld2[/^void link\(ImageLoader\* image, bool forceLazysBound.*?^\}/m] or abort 'link missing'
loader_link = loader[/^void ImageLoader::link\(.*?^\}/m] or abort 'ImageLoader::link missing'
abort 'link() runs translateSplitCacheTSDReads() after binds/callbacks have already run' if link_fn.include?('translateSplitCacheTSDReads')
tsd_hook = notify_fn.index('translateSplitCacheTSDReads();') or abort 'notifyBatch does not run translateSplitCacheTSDReads'
abort 'translateSplitCacheTSDReads is not before notifyBatchPartial' unless tsd_hook < notify_fn.index('notifyBatchPartial(')
abort 'translateSplitCacheTSDReads is not gated on dyld_image_state_rebased && !preflightOnly' unless notify_fn[0...tsd_hook] =~ /state == dyld_image_state_rebased\) && !preflightOnly/
guard_start = notify_fn[0...tsd_hook].rindex('#if defined(DARLING) && defined(__arm64__)') or abort 'notifyBatch: missing arm64 Darling guard'
abort 'notifyBatch: missing closing #endif before notifyBatchPartial' unless (end_rel = notify_fn[tsd_hook..].index('#endif')) && (tsd_hook + end_rel) < notify_fn.index('notifyBatchPartial(') && guard_start < tsd_hook
rebased_pos = loader_link.index('notifyBatch(dyld_image_state_rebased') or abort 'ImageLoader::link missing rebased notifyBatch'
bind_pos = loader_link.index('recursiveBindWithAccounting(') or abort 'ImageLoader::link missing recursiveBindWithAccounting'
abort 'ImageLoader::link sends rebased after recursiveBindWithAccounting' unless rebased_pos < bind_pos

cache_table_fn = cache_cpp[/^static const dyld_cache_image_info\* cacheImageTable\(.*?^\}/m] or abort 'cacheImageTable missing'
entry_fn = cache_cpp[/^const mach_header\* DyldSharedCache::getIndexedImageEntry\(.*?^\}/m] or abort 'getIndexedImageEntry missing'
path_fn = cache_cpp[/^\s*const char\* DyldSharedCache::getIndexedImagePath\(.*?^\}/m] or abort 'getIndexedImagePath missing'

Dir.mktmpdir('darling-tsd-override-wiring-') do |dir|
  File.write("#{dir}/test.cpp", <<~CPP)
    #include <stdint.h>
    #include <stddef.h>
    #include <stdarg.h>
    #include <stdio.h>
    #include <string.h>
    #include <vector>
    #include <string>
    #include <set>
    #include <map>
    #include <stdexcept>

    #define DARLING 1
    #define __arm64__ 1

    static int failures = 0;
    #define CHECK(cond) do { if (!(cond)) { printf("FAIL line %d: %s\\n", __LINE__, #cond); ++failures; } } while (0)

    struct mach_header { uint32_t magic; };
    struct dyld_cache_header {
      char magic[16];
      uint32_t mappingOffset, mappingCount, imagesOffset, imagesCount, imagesOffsetSplit, imagesCountSplit;
    };
    struct dyld_cache_mapping_info { uint64_t address, size, fileOffset; uint32_t maxProt, initProt; };
    struct dyld_cache_image_info { uint64_t address, modTime, inode; uint32_t pathFileOffset, pad; };
    static bool dyld_cache_header_is_split(const dyld_cache_header& h) { return h.imagesCount == 0 && h.imagesCountSplit != 0; }

    struct DyldSharedCache {
      dyld_cache_header header;
      bool split = true;
      bool isSplitCache() const { return split; }
      const mach_header* getIndexedImageEntry(uint32_t index, uint64_t& mTime, uint64_t& inode) const;
      const char* getIndexedImagePath(uint32_t index) const;
    };

    #{cache_table_fn}
    #{entry_fn}
    #{path_fn}

    namespace dyld3 {
      namespace darling_tsd {
        struct PatchStats { uint32_t sites, veneers, cpuZeroed, nops, trapped; };
      }
      struct SharedCacheLoadInfo { const ::DyldSharedCache* loadAddress = nullptr; };
      static std::vector<const mach_header*> gTranslatedHeaders;
      static std::set<const mach_header*> gDoneHeaders;
      static std::map<const mach_header*, darling_tsd::PatchStats> gStatsByHeader;
      static const mach_header* gFailHeader = nullptr;
      static const char* gFailError = nullptr;

      static const char* translateSplitCacheTSD(const SharedCacheLoadInfo&, const mach_header* image, darling_tsd::PatchStats* stats) {
        gTranslatedHeaders.push_back(image);
        if ( image == gFailHeader && gFailError != nullptr ) return gFailError;
        if ( gDoneHeaders.count(image) ) {
          if ( stats != nullptr ) memset(stats, 0, sizeof(*stats));
          return nullptr;
        }
        gDoneHeaders.insert(image);
        if ( stats != nullptr ) {
          auto it = gStatsByHeader.find(image);
          if ( it != gStatsByHeader.end() ) *stats = it->second;
          else memset(stats, 0, sizeof(*stats));
        }
        return nullptr;
      }
    }

    struct ImageLoader {
      struct LinkContext { bool verboseMapping = false; };
      const char* path = nullptr;
      bool cached = false;
      const mach_header* mh = nullptr;
      const char* getPath() const { return path; }
      bool inSharedCache() const { return cached; }
      const mach_header* machHeader() const { return mh; }
    };

    namespace dyld {
      #{record_struct}
      static ImageLoader::LinkContext gLinkContext;
      static dyld3::SharedCacheLoadInfo sSharedCacheLoadInfo;
      static std::vector<ImageLoader*> sAllImages;
      static std::vector<DiskOverrideOfCacheImage> sDiskOverridesOfCacheImages;
      static std::vector<std::string> gLogs;

      static const char* mkstringf(const char* fmt, ...) {
        static char buf[512];
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(buf, sizeof(buf), fmt, ap);
        va_end(ap);
        return buf;
      }
      static void halt(const char* msg) { throw std::runtime_error(msg); }
      static void log(const char* fmt, ...) {
        char buf[512];
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(buf, sizeof(buf), fmt, ap);
        va_end(ap);
        gLogs.emplace_back(buf);
      }

      #{tsd_block}#endif
    }

    struct CacheFixture {
      struct Layout {
        DyldSharedCache cache;
        dyld_cache_mapping_info mappings[1];
        dyld_cache_image_info images[3];
        mach_header headers[3];
        char paths[3][64];
      } layout;

      CacheFixture() {
        memset(&layout, 0, sizeof(layout));
        layout.cache.split = true;
        auto& h = layout.cache.header;
        memcpy(h.magic, "dyld_v1  arm64e", 15);
        h.mappingOffset = (uint32_t)offsetof(Layout, mappings);
        h.mappingCount = 1;
        h.imagesOffset = 0;
        h.imagesCount = 0;
        h.imagesOffsetSplit = (uint32_t)offsetof(Layout, images);
        h.imagesCountSplit = 3;

        layout.mappings[0].address = 0x180000000ULL;
        layout.mappings[0].size = 0x10000;

        const char* names[3] = {
          "/usr/lib/libobjc.A.dylib",
          "/usr/lib/system/libsystem_c.dylib",
          "/usr/lib/system/libsystem_kernel.dylib",
        };
        for (int i = 0; i < 3; ++i) {
          layout.headers[i].magic = 0xFEEDFACF;
          uintptr_t off = (uintptr_t)&layout.headers[i] - (uintptr_t)&layout;
          layout.images[i].address = layout.mappings[0].address + off;
          layout.images[i].modTime = 100 + i;
          layout.images[i].inode = 200 + i;
          layout.images[i].pathFileOffset = (uint32_t)((uintptr_t)layout.paths[i] - (uintptr_t)&layout);
          snprintf(layout.paths[i], sizeof(layout.paths[i]), "%s", names[i]);
        }
      }
      const DyldSharedCache* cache() const { return &layout.cache; }
      const mach_header* mh(int i) const { return &layout.headers[i]; }
    };

    static void resetState() {
      dyld::sAllImages.clear();
      dyld::sDiskOverridesOfCacheImages.clear();
      dyld::gLogs.clear();
      dyld::gLinkContext.verboseMapping = false;
      dyld3::gTranslatedHeaders.clear();
      dyld3::gDoneHeaders.clear();
      dyld3::gStatsByHeader.clear();
      dyld3::gFailHeader = nullptr;
      dyld3::gFailError = nullptr;
    }

    int main() {
      CacheFixture f;

      // 1. Bounds and sanity checking on DyldSharedCache::getIndexedImageEntry and getIndexedImagePath
      uint64_t mTime = 999, inode = 999;
      CHECK(f.cache()->getIndexedImageEntry(0, mTime, inode) == f.mh(0) && mTime == 100 && inode == 200);
      CHECK(f.cache()->getIndexedImageEntry(1, mTime, inode) == f.mh(1) && mTime == 101 && inode == 201);
      CHECK(strcmp(f.cache()->getIndexedImagePath(1), "/usr/lib/system/libsystem_c.dylib") == 0);
      mTime = 999; inode = 999;
      CHECK(f.cache()->getIndexedImageEntry(3, mTime, inode) == nullptr && mTime == 0 && inode == 0);
      CHECK(f.cache()->getIndexedImageEntry(UINT32_MAX, mTime, inode) == nullptr);
      CHECK(f.cache()->getIndexedImagePath(3) == nullptr);
      CHECK(f.cache()->getIndexedImagePath(UINT32_MAX) == nullptr);
      {
        CacheFixture bad;
        bad.layout.cache.header.mappingCount = 0;
        mTime = 999; inode = 999;
        CHECK(bad.cache()->getIndexedImageEntry(0, mTime, inode) == nullptr && mTime == 0 && inode == 0);

        bad = CacheFixture();
        bad.layout.cache.header.mappingOffset = 0;
        CHECK(bad.cache()->getIndexedImageEntry(0, mTime, inode) == nullptr);

        bad = CacheFixture();
        bad.layout.cache.header.mappingOffset = 1025;
        CHECK(bad.cache()->getIndexedImageEntry(0, mTime, inode) == nullptr);

        bad = CacheFixture();
        bad.layout.images[0].address = bad.layout.mappings[0].address - 0x1000;
        mTime = 999; inode = 999;
        CHECK(bad.cache()->getIndexedImageEntry(0, mTime, inode) == nullptr && mTime == 0 && inode == 0);

        bad = CacheFixture();
        bad.layout.images[0].pathFileOffset = 0;
        CHECK(bad.cache()->getIndexedImagePath(0) == nullptr);

        bad = CacheFixture();
        bad.layout.cache.header.imagesOffsetSplit = 0;
        CHECK(bad.cache()->getIndexedImageEntry(0, mTime, inode) == nullptr);
        CHECK(bad.cache()->getIndexedImagePath(0) == nullptr);

        // Non-split header table + zero offset guard
        bad = CacheFixture();
        bad.layout.cache.header.imagesOffset = bad.layout.cache.header.imagesOffsetSplit;
        bad.layout.cache.header.imagesCount = 3;
        bad.layout.cache.header.imagesOffsetSplit = 0;
        bad.layout.cache.header.imagesCountSplit = 0;
        CHECK(bad.cache()->getIndexedImageEntry(1, mTime, inode) == bad.mh(1));
        CHECK(strcmp(bad.cache()->getIndexedImagePath(1), "/usr/lib/system/libsystem_c.dylib") == 0);
        bad.layout.cache.header.imagesOffset = 0;
        CHECK(bad.cache()->getIndexedImageEntry(0, mTime, inode) == nullptr);
        CHECK(bad.cache()->getIndexedImagePath(0) == nullptr);
      }

      // 2. Null or non-split cache is a no-op
      resetState();
      dyld::sSharedCacheLoadInfo.loadAddress = nullptr;
      dyld::translateSplitCacheTSDReads();
      CHECK(dyld3::gTranslatedHeaders.empty());

      f.layout.cache.split = false;
      dyld::sSharedCacheLoadInfo.loadAddress = f.cache();
      ImageLoader cachedObjc{"/usr/lib/libobjc.A.dylib", true, f.mh(0)};
      dyld::sAllImages.push_back(&cachedObjc);
      dyld::translateSplitCacheTSDReads();
      CHECK(dyld3::gTranslatedHeaders.empty());
      f.layout.cache.split = true;

      // 3. Pure-Darling process (no inSharedCache() image in sAllImages, even with disk overrides) must not open .tsdsites
      resetState();
      mach_header diskLibcHeader{0xFEEDFACF};
      ImageLoader mainExe{"/usr/bin/pure_darling", false, &diskLibcHeader};
      ImageLoader diskLibc{"/tmp/stage/lib/libsystem_c.dylib", false, &diskLibcHeader};
      dyld::sAllImages.push_back(&mainExe);
      dyld::sAllImages.push_back(&diskLibc);
      dyld::sDiskOverridesOfCacheImages.push_back({&diskLibc, 1});
      dyld::translateSplitCacheTSDReads();
      CHECK(dyld3::gTranslatedHeaders.empty());
      CHECK(dyld::gLogs.empty());

      // 4. Split-cache image loaded alongside disk overrides translates both in-cache and disk-overridden cache images
      resetState();
      dyld::gLinkContext.verboseMapping = true;
      dyld3::gStatsByHeader[f.mh(0)] = {5, 4, 1, 0, 0};
      dyld3::gStatsByHeader[f.mh(1)] = {12, 11, 0, 1, 0};
      dyld3::gStatsByHeader[f.mh(2)] = {0, 0, 0, 0, 0};
      ImageLoader diskKernel{"/usr/lib/system/libsystem_kernel.dylib", false, &diskLibcHeader};
      dyld::sAllImages.push_back(&mainExe);
      dyld::sAllImages.push_back(&diskLibc);
      dyld::sAllImages.push_back(&diskKernel);
      dyld::sAllImages.push_back(&cachedObjc);
      dyld::sDiskOverridesOfCacheImages.push_back({&diskLibc, 1});
      dyld::sDiskOverridesOfCacheImages.push_back({&diskKernel, 2});
      dyld::translateSplitCacheTSDReads();
      CHECK(dyld3::gTranslatedHeaders.size() == 3);
      CHECK(dyld3::gTranslatedHeaders[0] == f.mh(0));
      CHECK(dyld3::gTranslatedHeaders[1] == f.mh(1));
      CHECK(dyld3::gTranslatedHeaders[2] == f.mh(2));
      CHECK(dyld::gLogs.size() == 2);
      CHECK(dyld::gLogs[0].find("/usr/lib/libobjc.A.dylib: 5 sites, 4 veneers, 1 cpu-index") != std::string::npos);
      CHECK(dyld::gLogs[1].find("/usr/lib/system/libsystem_c.dylib: 12 sites, 11 veneers, 0 cpu-index, 1 nops") != std::string::npos);

      // 5. Idempotency: second call skips re-logging already-translated images
      dyld::gLogs.clear();
      dyld3::gTranslatedHeaders.clear();
      dyld::translateSplitCacheTSDReads();
      CHECK(dyld3::gTranslatedHeaders.size() == 3);
      CHECK(dyld::gLogs.empty());

      // 6. Out-of-bounds cacheImageIndex halts loudly with fallback path and never passes nullptr
      resetState();
      dyld::sAllImages.push_back(&cachedObjc);
      dyld::sDiskOverridesOfCacheImages.push_back({&diskLibc, 99});
      bool threw = false;
      try {
        dyld::translateSplitCacheTSDReads();
      } catch (const std::runtime_error& e) {
        threw = true;
        CHECK(strstr(e.what(), "/tmp/stage/lib/libsystem_c.dylib") != nullptr);
        CHECK(strstr(e.what(), "missing cache image entry for index 99") != nullptr);
      }
      CHECK(threw);
      CHECK(dyld3::gTranslatedHeaders.size() == 1 && dyld3::gTranslatedHeaders[0] == f.mh(0));

      // 6b. Null record.image or null image->getPath() falls back cleanly to "<unknown>"
      resetState();
      dyld::sAllImages.push_back(&cachedObjc);
      dyld::sDiskOverridesOfCacheImages.push_back({nullptr, 99});
      threw = false;
      try {
        dyld::translateSplitCacheTSDReads();
      } catch (const std::runtime_error& e) {
        threw = true;
        CHECK(strstr(e.what(), "<unknown>") != nullptr);
        CHECK(strstr(e.what(), "missing cache image entry for index 99") != nullptr);
      }
      CHECK(threw);

      resetState();
      ImageLoader nullPathImage{nullptr, false, &diskLibcHeader};
      dyld::sAllImages.push_back(&cachedObjc);
      dyld::sDiskOverridesOfCacheImages.push_back({&nullPathImage, 99});
      threw = false;
      try {
        dyld::translateSplitCacheTSDReads();
      } catch (const std::runtime_error& e) {
        threw = true;
        CHECK(strstr(e.what(), "<unknown>") != nullptr);
      }
      CHECK(threw);

      // 6c. Valid path with null mhInCache (e.g. address below mapping 0) halts with canonical cache path
      resetState();
      CacheFixture badAddr;
      badAddr.layout.images[1].address = badAddr.layout.mappings[0].address - 0x1000;
      dyld::sSharedCacheLoadInfo.loadAddress = badAddr.cache();
      ImageLoader badCachedObjc{"/usr/lib/libobjc.A.dylib", true, badAddr.mh(0)};
      dyld::sAllImages.push_back(&badCachedObjc);
      dyld::sDiskOverridesOfCacheImages.push_back({&diskLibc, 1});
      threw = false;
      try {
        dyld::translateSplitCacheTSDReads();
      } catch (const std::runtime_error& e) {
        threw = true;
        CHECK(strstr(e.what(), "/usr/lib/system/libsystem_c.dylib") != nullptr);
        CHECK(strstr(e.what(), "missing cache image entry for index 1") != nullptr);
      }
      CHECK(threw);
      dyld::sSharedCacheLoadInfo.loadAddress = f.cache();

      // 7. Error returned by translateSplitCacheTSD on a disk-overridden image halts with canonical cache path
      resetState();
      dyld::sAllImages.push_back(&cachedObjc);
      dyld::sDiskOverridesOfCacheImages.push_back({&diskLibc, 1});
      dyld3::gFailHeader = f.mh(1);
      dyld3::gFailError = "synthetic TSD table mismatch";
      threw = false;
      try {
        dyld::translateSplitCacheTSDReads();
      } catch (const std::runtime_error& e) {
        threw = true;
        CHECK(strstr(e.what(), "/usr/lib/system/libsystem_c.dylib") != nullptr);
        CHECK(strstr(e.what(), "synthetic TSD table mismatch") != nullptr);
      }
      CHECK(threw);

      if ( failures != 0 )
        return 1;
      puts("PASS darling-tsd-override-wiring");
      return 0;
    }
  CPP

  out, status = Open3.capture2e('clang++', '-std=c++17', '-O1', '-Wall', '-Wextra', "#{dir}/test.cpp", '-o', "#{dir}/test")
  abort out unless status.success?
  out, status = Open3.capture2e('timeout', '30', "#{dir}/test")
  puts out
  abort 'darling-tsd-override-wiring failed' unless status.success?
end
