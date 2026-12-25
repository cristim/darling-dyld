# Host test for DyldSharedCache::forEachReExportedImage on a synthetic split
# shared cache with real Mach-O headers and load commands.
# Extracts DyldSharedCache::inCache and DyldSharedCache::forEachReExportedImage
# verbatim from dyld3/shared-cache/DyldSharedCache.cpp.
# Usage: ruby tests/split-cache-reexport-children.rb [checkout]
require 'tmpdir'
require 'open3'

root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
cache_src = File.read("#{root}/dyld3/shared-cache/DyldSharedCache.cpp")

in_cache_fn = cache_src[/^bool DyldSharedCache::inCache\(.*?^\}/m] or
  abort 'DyldSharedCache::inCache missing'
foreach_fn = cache_src[/^void DyldSharedCache::forEachReExportedImage\(.*?^\}/m] or
  abort 'DyldSharedCache::forEachReExportedImage missing'

Dir.mktmpdir('split-cache-reexport-') do |dir|
  File.write("#{dir}/test.cpp", <<~CPP)
    #include <stdint.h>
    #include <stddef.h>
    #include <stdio.h>
    #include <stdlib.h>
    #include <string.h>
    #include <new>
    #include <vector>
    #include <map>
    #include <string>

    extern "C" {
      void* _NSConcreteStackBlock[32];
      void* _NSConcreteGlobalBlock[32];
      void _Block_object_assign(void*, const void*, const int) {}
      void _Block_object_dispose(const void*, const int) {}
    }

    static int failures = 0;
    #define CHECK(cond) do { if (!(cond)) { printf("FAIL line %d: %s\\n", __LINE__, #cond); ++failures; } } while (0)

    enum { VM_PROT_WRITE = 2 };
    static constexpr uint32_t MH_MAGIC = 0xfeedfaceu;
    static constexpr uint32_t MH_MAGIC_64 = 0xfeedfacfu;
    static constexpr uint32_t LC_LOAD_DYLIB = 0x0cu;
    static constexpr uint32_t LC_LOAD_WEAK_DYLIB = 0x80000018u;
    static constexpr uint32_t LC_REEXPORT_DYLIB = 0x8000001fu;
    static constexpr uint32_t LC_LOAD_UPWARD_DYLIB = 0x80000023u;

    struct mach_header { uint32_t magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags; };
    struct mach_header_64 { uint32_t magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved; };
    struct load_command { uint32_t cmd, cmdsize; };
    struct lc_str { uint32_t offset; };
    struct dylib { lc_str name; uint32_t timestamp, current_version, compatibility_version; };
    struct dylib_command { uint32_t cmd, cmdsize; dylib dylib; };

    struct dyld_cache_mapping_info { uint64_t address, size, fileOffset; uint32_t maxProt, initProt; };
    struct dyld_cache_image_info { uint64_t address, modTime, inode; uint32_t pathFileOffset, pad; };
    struct dyld_cache_header {
      char magic[16];
      uint32_t mappingOffset, mappingCount;
      uint64_t sharedRegionStart;
      uint32_t imagesOffset, imagesCount;
    };
    static bool dyld_cache_header_is_split(const dyld_cache_header&) { return true; }

    struct DyldSharedCache {
      dyld_cache_header header{};
      std::vector<dyld_cache_image_info> images;
      const dyld_cache_image_info* tableOverride = nullptr;
      uint32_t tableOverrideCount = 0;
      std::map<std::string, uint32_t> pathMap;
      uint64_t regionStart = 0;
      uint64_t regionSize = 0;

      void syncTable() {
        dyld_cache_image_info* dst = (dyld_cache_image_info*)((uint8_t*)this + 0x200);
        if ( !images.empty() )
          memcpy(dst, images.data(), images.size() * sizeof(dyld_cache_image_info));
      }
      const dyld_cache_image_info* imageTable(uint32_t& count) const {
        if ( tableOverride != nullptr ) {
          count = tableOverrideCount;
          return tableOverride;
        }
        count = (uint32_t)images.size();
        return images.empty() ? nullptr : (const dyld_cache_image_info*)((const uint8_t*)this + 0x200);
      }
      const mach_header* getIndexedImageEntry(uint32_t index, uint64_t& mTime, uint64_t& inode) const {
        const dyld_cache_mapping_info* mappings = (const dyld_cache_mapping_info*)((const char*)this + header.mappingOffset);
        mTime = images[index].modTime;
        inode = images[index].inode;
        return (const mach_header*)((const uint8_t*)this + (images[index].address - mappings[0].address));
      }
      bool hasImagePath(const char* path, uint32_t& imageIndex) const {
        auto it = pathMap.find(path);
        if (it == pathMap.end()) return false;
        imageIndex = it->second;
        return true;
      }
      void forEachRegion(void (^handler)(const void*, uint64_t, uint64_t, uint32_t, uint32_t, uint64_t)) const {
        handler(this, regionStart, regionSize, 1, 1, 0);
      }
      bool inCache(const void* addr, size_t length, bool& readOnly) const;
      void forEachReExportedImage(uint32_t imageIndex, void (^handler)(uint32_t childImageIndex)) const;
    };

    #{in_cache_fn}
    #{foreach_fn}

    static size_t appendDylibCmd(std::vector<uint8_t>& buf, uint32_t cmd, const char* path, bool nulTerminate = true, uint32_t nameOffOverride = 0, uint32_t cmdsizeOverride = 0) {
      const size_t pathBytes = strlen(path) + (nulTerminate ? 1 : 0);
      const size_t rawSize = sizeof(dylib_command) + pathBytes;
      const uint32_t alignedSize = (uint32_t)((rawSize + 7) & ~7u);
      const size_t start = buf.size();
      buf.resize(start + alignedSize, nulTerminate ? 0 : 'A');
      dylib_command* dc = (dylib_command*)(buf.data() + start);
      dc->cmd = cmd;
      dc->cmdsize = cmdsizeOverride ? cmdsizeOverride : alignedSize;
      dc->dylib.name.offset = nameOffOverride ? nameOffOverride : (uint32_t)sizeof(dylib_command);
      memcpy(buf.data() + start + sizeof(dylib_command), path, pathBytes);
      return start;
    }

    static void initHeader64(std::vector<uint8_t>& buf, size_t mhOff, uint32_t ncmds, uint32_t sizeofcmds, uint32_t magic = MH_MAGIC_64) {
      mach_header_64* mh = (mach_header_64*)(buf.data() + mhOff);
      memset(mh, 0, sizeof(*mh));
      mh->magic = magic;
      mh->ncmds = ncmds;
      mh->sizeofcmds = sizeofcmds;
    }

    static std::vector<uint32_t> collect(DyldSharedCache* cache, uint32_t index) {
      cache->syncTable();
      __block std::vector<uint32_t> out;
      cache->forEachReExportedImage(index, ^(uint32_t child) { out.push_back(child); });
      return out;
    }

    int main() {
      const size_t kBufSize = 16384;
      std::vector<uint8_t> mem(kBufSize, 0);
      DyldSharedCache* cache = (DyldSharedCache*)mem.data();
      new (cache) DyldSharedCache();

      const uint64_t kBase = 0x180000000ull;
      cache->header.mappingOffset = 0x100;
      cache->header.mappingCount = 1;
      cache->header.sharedRegionStart = kBase;
      cache->regionStart = kBase;
      cache->regionSize = kBufSize;
      dyld_cache_mapping_info* map0 = (dyld_cache_mapping_info*)(mem.data() + 0x100);
      map0->address = kBase;
      map0->size = kBufSize;
      map0->fileOffset = 0;

      // Put synthetic Mach-O images starting at offset 0x1000
      size_t cursor = 0x1000;
      auto makeImage = [&](const char* path, auto buildFn) -> uint32_t {
        uint32_t idx = (uint32_t)cache->images.size();
        size_t off = (cursor + 15) & ~15u;
        std::vector<uint8_t> imgBuf;
        buildFn(imgBuf);
        memcpy(mem.data() + off, imgBuf.data(), imgBuf.size());
        cursor = off + imgBuf.size();
        dyld_cache_image_info info{};
        info.address = kBase + off;
        cache->images.push_back(info);
        cache->pathMap[path] = idx;
        return idx;
      };

      // 0: valid parent with re-export, regular, weak, upward, and non-cache re-export
      const uint32_t idxParent = makeImage("/System/Library/Parent.framework/Parent", [](std::vector<uint8_t>& b) {
        b.resize(sizeof(mach_header_64), 0);
        appendDylibCmd(b, LC_LOAD_DYLIB, "/System/Library/Regular.framework/Regular");
        appendDylibCmd(b, LC_LOAD_WEAK_DYLIB, "/System/Library/Weak.framework/Weak");
        appendDylibCmd(b, LC_LOAD_UPWARD_DYLIB, "/System/Library/Upward.framework/Upward");
        appendDylibCmd(b, LC_REEXPORT_DYLIB, "/System/Library/Child.framework/Child");
        appendDylibCmd(b, LC_REEXPORT_DYLIB, "/System/Library/NotInCache.framework/NotInCache");
        initHeader64(b, 0, 5, (uint32_t)(b.size() - sizeof(mach_header_64)));
      });
      const uint32_t idxChild = makeImage("/System/Library/Child.framework/Child", [](std::vector<uint8_t>& b) {
        b.resize(sizeof(mach_header_64), 0);
        initHeader64(b, 0, 0, 0);
      });
      makeImage("/System/Library/Regular.framework/Regular", [](std::vector<uint8_t>& b) { b.resize(sizeof(mach_header_64), 0); initHeader64(b, 0, 0, 0); });
      makeImage("/System/Library/Weak.framework/Weak", [](std::vector<uint8_t>& b) { b.resize(sizeof(mach_header_64), 0); initHeader64(b, 0, 0, 0); });
      makeImage("/System/Library/Upward.framework/Upward", [](std::vector<uint8_t>& b) { b.resize(sizeof(mach_header_64), 0); initHeader64(b, 0, 0, 0); });

      // 5: 32-bit MH_MAGIC header re-exporting child
      const uint32_t idx32 = makeImage("/System/Library/Legacy32.framework/Legacy32", [](std::vector<uint8_t>& b) {
        b.resize(sizeof(mach_header), 0);
        appendDylibCmd(b, LC_REEXPORT_DYLIB, "/System/Library/Child.framework/Child");
        mach_header* mh = (mach_header*)b.data();
        mh->magic = MH_MAGIC;
        mh->ncmds = 1;
        mh->sizeofcmds = (uint32_t)(b.size() - sizeof(mach_header));
      });

      // 6: invalid magic
      const uint32_t idxBadMagic = makeImage("/bad/magic", [](std::vector<uint8_t>& b) {
        b.resize(sizeof(mach_header_64), 0);
        initHeader64(b, 0, 0, 0, 0x12345678u);
      });

      // 7: truncated cmdsize past sizeofcmds
      const uint32_t idxTruncCmd = makeImage("/bad/trunc", [](std::vector<uint8_t>& b) {
        b.resize(sizeof(mach_header_64), 0);
        appendDylibCmd(b, LC_REEXPORT_DYLIB, "/System/Library/Child.framework/Child", true, 0, 0x400);
        initHeader64(b, 0, 1, (uint32_t)(b.size() - sizeof(mach_header_64)));
      });

      // 8: non-NUL-terminated string inside LC_REEXPORT_DYLIB
      const uint32_t idxNoNul = makeImage("/bad/nonul", [](std::vector<uint8_t>& b) {
        b.resize(sizeof(mach_header_64), 0);
        const char* path = "/System/Library/Child.framework/Child";
        const size_t start = b.size();
        b.resize(start + sizeof(dylib_command) + strlen(path), 'A');
        dylib_command* dc = (dylib_command*)(b.data() + start);
        dc->cmd = LC_REEXPORT_DYLIB;
        dc->cmdsize = (uint32_t)(sizeof(dylib_command) + strlen(path));
        dc->dylib.name.offset = (uint32_t)sizeof(dylib_command);
        memcpy(b.data() + start + sizeof(dylib_command), path, strlen(path));
        initHeader64(b, 0, 1, (uint32_t)(b.size() - sizeof(mach_header_64)));
      });

      // 9: sizeofcmds exceeds cache mapping
      const uint32_t idxHugeCmds = makeImage("/bad/hugecmds", [](std::vector<uint8_t>& b) {
        b.resize(sizeof(mach_header_64), 0);
        initHeader64(b, 0, 1, 0x100000u);
      });

      // 10: multiple LC_REEXPORT_DYLIB commands on one image
      const uint32_t idxMulti = makeImage("/System/Library/Multi.framework/Multi", [](std::vector<uint8_t>& b) {
        b.resize(sizeof(mach_header_64), 0);
        appendDylibCmd(b, LC_REEXPORT_DYLIB, "/System/Library/Child.framework/Child");
        appendDylibCmd(b, LC_REEXPORT_DYLIB, "/System/Library/Regular.framework/Regular");
        initHeader64(b, 0, 2, (uint32_t)(b.size() - sizeof(mach_header_64)));
      });

      // 11: cmdsize == 0 (must terminate immediately, no infinite loop)
      const uint32_t idxZeroCmd = makeImage("/bad/zerocmd", [](std::vector<uint8_t>& b) {
        b.resize(sizeof(mach_header_64) + sizeof(load_command), 0);
        initHeader64(b, 0, 4, sizeof(load_command));
      });

      // 12: cmdsize < sizeof(load_command)
      const uint32_t idxTinyCmd = makeImage("/bad/tinycmd", [](std::vector<uint8_t>& b) {
        b.resize(sizeof(mach_header_64) + sizeof(load_command), 0);
        load_command* lc = (load_command*)(b.data() + sizeof(mach_header_64));
        lc->cmd = LC_REEXPORT_DYLIB;
        lc->cmdsize = 4;
        initHeader64(b, 0, 1, sizeof(load_command));
      });

      // 13: LC_REEXPORT_DYLIB with cmdsize < sizeof(dylib_command)
      const uint32_t idxShortDylib = makeImage("/bad/shortdylib", [](std::vector<uint8_t>& b) {
        b.resize(sizeof(mach_header_64) + 16, 0);
        load_command* lc = (load_command*)(b.data() + sizeof(mach_header_64));
        lc->cmd = LC_REEXPORT_DYLIB;
        lc->cmdsize = 16;
        initHeader64(b, 0, 1, 16);
      });

      // 14: name.offset < sizeof(dylib_command)
      const uint32_t idxSmallNameOff = makeImage("/bad/smallnameoff", [](std::vector<uint8_t>& b) {
        b.resize(sizeof(mach_header_64), 0);
        appendDylibCmd(b, LC_REEXPORT_DYLIB, "/System/Library/Child.framework/Child", true, 8);
        initHeader64(b, 0, 1, (uint32_t)(b.size() - sizeof(mach_header_64)));
      });

      // 15: name.offset >= cmdsize
      const uint32_t idxHugeNameOff = makeImage("/bad/hugenameoff", [](std::vector<uint8_t>& b) {
        b.resize(sizeof(mach_header_64), 0);
        appendDylibCmd(b, LC_REEXPORT_DYLIB, "/System/Library/Child.framework/Child", true, 0x200);
        initHeader64(b, 0, 1, (uint32_t)(b.size() - sizeof(mach_header_64)));
      });

      // 16: ncmds larger than remaining commands
      const uint32_t idxTooManyCmds = makeImage("/bad/toomany", [](std::vector<uint8_t>& b) {
        b.resize(sizeof(mach_header_64), 0);
        initHeader64(b, 0, 10, 0);
      });

      // 17: unaligned cmdsize
      const uint32_t idxUnalignedCmd = makeImage("/bad/unalignedcmd", [](std::vector<uint8_t>& b) {
        b.resize(sizeof(mach_header_64), 0);
        const char* path = "/System/Library/Child.framework/Child";
        const size_t cmdSz = sizeof(dylib_command) + strlen(path) + 1; // intentionally check alignment
        const uint32_t badSz = (uint32_t)((cmdSz % 4 == 0) ? (cmdSz + 1) : cmdSz);
        b.resize(sizeof(mach_header_64) + badSz, 0);
        dylib_command* dc = (dylib_command*)(b.data() + sizeof(mach_header_64));
        dc->cmd = LC_REEXPORT_DYLIB;
        dc->cmdsize = badSz;
        dc->dylib.name.offset = (uint32_t)sizeof(dylib_command);
        memcpy(b.data() + sizeof(mach_header_64) + sizeof(dylib_command), path, strlen(path) + 1);
        initHeader64(b, 0, 1, badSz);
      });

      CHECK(collect(cache, idxParent) == (std::vector<uint32_t>{idxChild}));
      CHECK(collect(cache, idxChild).empty());
      CHECK(collect(cache, idx32) == (std::vector<uint32_t>{idxChild}));
      CHECK(collect(cache, idxMulti) == (std::vector<uint32_t>{idxChild, 2u}));
      CHECK(collect(cache, idxBadMagic).empty());
      CHECK(collect(cache, idxTruncCmd).empty());
      CHECK(collect(cache, idxNoNul).empty());
      CHECK(collect(cache, idxHugeCmds).empty());
      CHECK(collect(cache, idxZeroCmd).empty());
      CHECK(collect(cache, idxTinyCmd).empty());
      CHECK(collect(cache, idxShortDylib).empty());
      CHECK(collect(cache, idxSmallNameOff).empty());
      CHECK(collect(cache, idxHugeNameOff).empty());
      CHECK(collect(cache, idxTooManyCmds).empty());
      CHECK(collect(cache, idxUnalignedCmd).empty());
      CHECK(collect(cache, 999).empty());

      // MH_MAGIC_64 placed so sizeof(mach_header) fits but sizeof(mach_header_64) overflows the cache region
      const size_t edgeOff = kBufSize - sizeof(mach_header);
      mach_header* edgeMh = (mach_header*)(mem.data() + edgeOff);
      edgeMh->magic = MH_MAGIC_64;
      dyld_cache_image_info edgeInfo{};
      edgeInfo.address = kBase + edgeOff;
      cache->images.push_back(edgeInfo);
      CHECK(collect(cache, (uint32_t)(cache->images.size() - 1)).empty());

      // Unaligned mach_header pointer
      dyld_cache_image_info unalignedMh{};
      unalignedMh.address = kBase + 0x1002;
      cache->images.push_back(unalignedMh);
      CHECK(collect(cache, (uint32_t)(cache->images.size() - 1)).empty());

      // imageAddr < baseAddr (underflow guard)
      dyld_cache_image_info underflowInfo{};
      underflowInfo.address = kBase - 0x100;
      cache->images.push_back(underflowInfo);
      CHECK(collect(cache, (uint32_t)(cache->images.size() - 1)).empty());

      // hasImagePath returning childIndex >= imagesCount is ignored
      cache->pathMap["/System/Library/Child.framework/Child"] = (uint32_t)cache->images.size() + 5;
      CHECK(collect(cache, idxParent).empty());
      cache->pathMap["/System/Library/Child.framework/Child"] = idxChild;

      // Out-of-bounds image address (past regionSize)
      dyld_cache_image_info badAddr{};
      badAddr.address = kBase + kBufSize + 0x100;
      cache->images.push_back(badAddr);
      CHECK(collect(cache, (uint32_t)(cache->images.size() - 1)).empty());

      // dylibs table entry outside cache region (inCache(&dylibs[imageIndex]) guard)
      dyld_cache_image_info oobDylib{};
      oobDylib.address = kBase + 0x1000;
      cache->tableOverride = &oobDylib;
      cache->tableOverrideCount = 1;
      CHECK(collect(cache, 0).empty());
      cache->tableOverride = nullptr;
      cache->tableOverrideCount = 0;

      cache->~DyldSharedCache();
      printf(failures ? "RESULT failed (%d)\\n" : "RESULT ok\\n", failures);
      return failures != 0;
    }
  CPP

  out, st = Open3.capture2e('clang++', '-std=c++17', '-fblocks', '-Wall', '-Wextra', '-Werror', "#{dir}/test.cpp", '-o', "#{dir}/test")
  abort out unless st.success?
  out, st = Open3.capture2e("#{dir}/test")
  puts out
  abort 'split-cache-reexport-children test failed' unless st.success? && out.include?('RESULT ok')
  puts 'PASS split-cache-reexport-children'
end
