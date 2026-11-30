# Lazy slide of a split cache (mapSplitCachePrivate with kSplitCacheSlideLazy + slideSplitCacheImagePages), run
# against the synthetic 8-image cache of tests/gen-closure-scan-fixture.py. No Apple cache content is used.
# Proves: at map time only the chain page owned by no image is rebased; sliding an image rebases the chain pages
# of its data segments once (C and D share a page); after sliding every image the data mapping equals the eager
# result byte for byte (same process, so PAC signatures are equal too); a mutation that forgets the processed
# pages makes the second owner of a shared page fail.
# Requires Linux (MAP_FIXED, /proc/self/maps), Ruby, python3 and clang++. Signs with the host's PAC when it has
# it, else leaves authenticated pointers alone (like tests/split-cache-mapping.rb).
# Usage: ruby tests/split-cache-lazy.rb [checkout]
require 'tmpdir'
require 'open3'
require 'rbconfig'
require 'fileutils'
root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
require_relative 'split-cache-harness'
require_relative 'patch-fixture-program'

HWCAP_PACA = 1 << 30
host_hwcap = File.binread('/proc/self/auxv').unpack('Q*').each_slice(2).find { |type, _| type == 16 }&.last.to_i
auth = RbConfig::CONFIG['host_cpu'] =~ /aarch64|arm64/ && (host_hwcap & HWCAP_PACA) != 0 ? 'sign' : 'leave'

# The processed-page test of the image slider, the one thing the mutant removes.
SKIP_TEST = '((bitmap[p >> 3] & (1u << (p & 7))) != 0)'

Dir.mktmpdir('split-cache-lazy-') do |dir|
  source = <<~CPP
    #{SplitCacheHarness.prefix(root)}
    #include <sys/wait.h>
    #{PatchFixtureProgram::PREFIX}

    static const uint64_t kBase = 0x180000000ULL, kRegion = 0x80000, kPage = 0x4000, kData = kBase + 0x28000, kPages = 8;
    static const mach_header *image(char name) { return (const mach_header *)(kBase + 0x8000 + kPage * (unsigned)(name - 'A')); }
    static uint64_t word(unsigned page, unsigned offset) { return *(const uint64_t *)(kData + page * kPage + offset); }
    static std::string permissions(uint64_t address) {
      FILE *maps = fopen("/proc/self/maps", "r"); assert(maps);
      char line[512]; std::string perms = "unmapped";
      while (fgets(line, sizeof line, maps)) {
        unsigned long long start, end; char p[8];
        if (sscanf(line, "%llx-%llx %7s", &start, &end, p) == 3 && address >= start && address < end) { perms = p; break; }
      }
      fclose(maps); return perms;
    }
    static SharedCacheLoadInfo mapLazy(const std::string &mainFile, SplitCacheAuthMode auth, SplitCacheMapStats *stats) {
      SharedCacheLoadInfo result = {};
      bool ok = mapSplitCachePrivate(mainFile.c_str(), false, &result, stats, auth, kSplitCacheSlideLazy);
      if (!ok) printf("map failed: %s\\n", result.errorMessage);
      assert(ok && result.loadAddress == (const DyldSharedCache *)kBase);
      return result;
    }
    // Slides one image; the stats of that call alone.
    static SplitCacheMapStats slide(const SharedCacheLoadInfo &cache, char name) {
      SplitCacheMapStats stats; memset(&stats, 0xAA, sizeof stats);
      const char *error = slideSplitCacheImagePages(cache, image(name), &stats);
      if (error) printf("slide %c failed: %s\\n", name, error);
      assert(error == nullptr);
      return stats;
    }

    int main(int argc, char **argv) {
      assert(argc >= 4);
      const std::string dir = argv[1], mode = argv[2], mainFile = dir + "/dyld_shared_cache_arm64e";
      const bool sign = !strcmp(argv[3], "sign");
      const SplitCacheAuthMode auth = sign ? kSplitCacheAuthSign : kSplitCacheAuthLeaveAlone;

      if (mode == "gotpage") {
        // tests/gen-split-cache-fixture.py --variant patch_owned: the last image owns the page of every GOT slot the patch info lists.
        // The GOT override writes such a slot whoever owns the page, so the page must be slid when the cache is mapped.
        const Fixture f = loadManifest(dir);
        const uint64_t region = 0x80000, gotPage = f.gotMapAddr;
        assert(f.images.size() == 4 && f.gotMapSize == 3 * kPage);
        std::vector<uint8_t> onDisk(kPage);
        int fd = ::open((dir + "/cache.03.patch").c_str(), O_RDONLY); assert(fd >= 0);
        assert(pread(fd, onDisk.data(), kPage, 4 * kPage) == (ssize_t)kPage); close(fd);
        SharedCacheLoadInfo lazy = {}; SplitCacheMapStats lazyStats = {};
        assert(mapSplitCachePrivate((dir + "/cache").c_str(), false, &lazy, &lazyStats, auth, kSplitCacheSlideLazy));
        assert(lazy.loadAddress == (const DyldSharedCache *)kBase && lazy.loadAddress->hasPatchInfoV4());
        printf("lazy map: pagesWithChains=%llu\\n", (unsigned long long)lazyStats.pagesWithChains);
        assert(memcmp((const void *)gotPage, onDisk.data(), kPage) != 0);
        SplitCacheMapStats owner; memset(&owner, 0xAA, sizeof owner);
        assert(slideSplitCacheImagePages(lazy, (const mach_header *)f.images[3].first, &owner) == nullptr);
        assert(owner.pagesWithChains == 0);
        std::vector<uint8_t> lazyPage((const uint8_t *)gotPage, (const uint8_t *)gotPage + kPage);
        assert(munmap((void *)kBase, region) == 0);
        SharedCacheLoadInfo eager = {}; SplitCacheMapStats eagerStats = {};
        assert(mapSplitCachePrivate((dir + "/cache").c_str(), false, &eager, &eagerStats, auth, kSplitCacheSlideEager));
        assert(lazyStats.pagesWithChains == eagerStats.pagesWithChains && memcmp(lazyPage.data(), (const void *)gotPage, kPage) == 0);
        printf("RESULT ok\\n");
        return 0;
      }
      std::vector<uint8_t> onDisk(kPages * kPage);
      int fd = ::open((mainFile + ".01").c_str(), O_RDONLY); assert(fd >= 0);
      assert(pread(fd, onDisk.data(), onDisk.size(), 9 * kPage) == (ssize_t)onDisk.size()); close(fd);
      auto pageIsOnDisk = [&](unsigned page) { return memcmp((const void *)(kData + page * kPage), onDisk.data() + page * kPage, kPage) == 0; };
      SplitCacheMapStats stats;

      if (mode == "mutant") {
        // C and D own one page: sliding D after C must not touch it again, and with that check gone it does.
        SharedCacheLoadInfo cache = mapLazy(mainFile, auth, &stats);
        slide(cache, 'C');
        SplitCacheMapStats again; const char *error = slideSplitCacheImagePages(cache, image('D'), &again);
        printf("RESULT %s\\n", error ? error : "no error");
        return 0;
      }

      if (mode == "grouping") {
        // F's data segment is made two pages long (its own page and G's). G is slid first, so the run F needs ends at the processed page.
        SharedCacheLoadInfo cache = mapLazy(mainFile, auth, &stats);
        slide(cache, 'G');
        uint8_t *f = (uint8_t *)image('F');
        assert(mprotect(f, kPage, PROT_READ | PROT_WRITE) == 0);
        uint64_t *vmsize = (uint64_t *)(f + 32 + 72 + 32);   // mach_header_64, __TEXT command, then vmsize of the __DATA command
        assert(*vmsize == kPage); *vmsize = 2 * kPage;
        stats = slide(cache, 'F');
        assert(stats.pagesWithChains == 1 && stats.plainRebased == 1);
        assert(word(5, 0) == kData + 5 * kPage + 0x40 && word(6, 0) == kData + 6 * kPage + 0x40);
        printf("RESULT ok\\n");
        return 0;
      }

      if (mode == "stale") {
        // A lazy mapping with one image slid, replaced at the same address by an eager one: nothing of the lazy state may survive.
        SharedCacheLoadInfo cache = mapLazy(mainFile, auth, &stats);
        slide(cache, 'A');
        assert(munmap((void *)kBase, kRegion) == 0);
        SharedCacheLoadInfo eager = {}; SplitCacheMapStats eagerStats;
        assert(mapSplitCachePrivate(mainFile.c_str(), false, &eager, &eagerStats, auth, kSplitCacheSlideEager));
        std::vector<uint8_t> before((const uint8_t *)kData, (const uint8_t *)kData + kPages * kPage);
        SplitCacheMapStats none; memset(&none, 0xAA, sizeof none);
        const char *error = slideSplitCacheImagePages(eager, image('B'), &none);
        assert(error == nullptr && none.pagesWithChains == 0 && none.plainRebased == 0);
        assert(memcmp(before.data(), (const void *)kData, before.size()) == 0);
        printf("RESULT ok\\n");
        return 0;
      }

      if (mode == "nopac") {
        // Signing needs PAC, and a lazy mapping says so when it maps, not from inside the first dlopen.
        gAuxvPath = argv[4];
        SharedCacheLoadInfo result = {};
        assert(!mapSplitCachePrivate(mainFile.c_str(), false, &result, &stats, kSplitCacheAuthSign, kSplitCacheSlideLazy));
        assert(result.errorMessage && strstr(result.errorMessage, "has no pointer authentication") && !result.loadAddress);
        void *probe = mmap((void *)kBase, kRegion, PROT_NONE, MAP_PRIVATE | MAP_ANON | MAP_FIXED_NOREPLACE, -1, 0);
        assert(probe == (void *)kBase); munmap(probe, kRegion);
        printf("RESULT ok\\n");
        return 0;
      }

      if (mode == "dataconst-off") {
        // DYLD_SHARED_REGION_DATA_CONST=0: the caller makes the DATA_CONST mapping writable after mapping, and sliding keeps it so.
        gEnableSharedCacheDataConst = false;
        SharedCacheLoadInfo cache = mapLazy(mainFile, auth, &stats);
        assert(permissions(kData) == "r--p");
        assert(mprotect((void *)kData, kPages * kPage, PROT_READ | PROT_WRITE) == 0);
        slide(cache, 'C');
        assert(permissions(kData + 2 * kPage) == "rw-p");
        assert(word(2, 0) == kData + 2 * kPage + 0x40);
        printf("RESULT ok\\n");
        return 0;
      }

      // A DATA_CONST mapping is read-only until the caller says otherwise and stays so around each slide; a plain one is rw throughout.
      const char *held = (mode == "full") ? "r--p" : "rw-p";
      SharedCacheLoadInfo cache = mapLazy(mainFile, auth, &stats);
      // Map time: the chain page of no image (two plain slots) and nothing else; the data mapping is still read-only.
      assert(stats.pagesWithChains == 1 && stats.plainRebased == 2 && stats.authSigned == 0 && stats.authLeftAlone == 0);
      assert(permissions(kData) == held && permissions(kData + 3 * kPage) == held);
      assert(word(3, 0x00) == kData + 0 * kPage + 0x20 && word(3, 0x08) == kBase + 0x8000 + kPage + 0x30);
      for (unsigned page : {0u, 1u, 2u, 4u, 5u, 6u, 7u}) assert(pageIsOnDisk(page));
      assert(!pageIsOnDisk(3));

      // C first: its data is the first half of the page it shares with D, and that page has three slots.
      stats = slide(cache, 'C');
      assert(stats.pagesWithChains == 1 && stats.plainRebased == 3);
      assert(word(2, 0x00) == kData + 2 * kPage + 0x40 && word(2, 0x08) == kData + 2 * kPage + 0x50 && word(2, 0x800) == kData + 2 * kPage + 0x840);
      assert(permissions(kData + 2 * kPage) == held);
      assert(pageIsOnDisk(0) && pageIsOnDisk(1) && pageIsOnDisk(4));
      // D shares that page: nothing left to do, and the page keeps its slid words.
      stats = slide(cache, 'D');
      assert(stats.pagesWithChains == 0 && stats.plainRebased == 0 && stats.authSigned == 0 && stats.authLeftAlone == 0);
      assert(word(2, 0x00) == kData + 2 * kPage + 0x40 && word(2, 0x800) == kData + 2 * kPage + 0x840);
      // A second slide of the same image is a no-op too.
      stats = slide(cache, 'C'); assert(stats.pagesWithChains == 0);
      // A: nine slots, one of them authenticated.
      stats = slide(cache, 'A');
      assert(stats.pagesWithChains == 1 && stats.plainRebased == 8 && stats.authSigned == (sign ? 1u : 0u) && stats.authLeftAlone == (sign ? 0u : 1u));
      assert(!pageIsOnDisk(0) && pageIsOnDisk(1));
      // H has no chain; B's page is B's own and its __OBJC_RO tail is no chain owner of anything.
      stats = slide(cache, 'H'); assert(stats.pagesWithChains == 0);
      stats = slide(cache, 'B'); assert(stats.pagesWithChains == 1 && stats.plainRebased == 1);
      // E's __LINKEDIT segment is an excluded kind and covers its page too; the page is still E's data.
      stats = slide(cache, 'E'); assert(stats.pagesWithChains == 1);
      stats = slide(cache, 'F'); assert(stats.pagesWithChains == 1);
      stats = slide(cache, 'G'); assert(stats.pagesWithChains == 1);

      // Everything slid: the data mapping equals what the eager mapper makes of the same files, in this process.
      std::vector<uint8_t> lazyData((const uint8_t *)kData, (const uint8_t *)kData + kPages * kPage);
      assert(munmap((void *)kBase, kRegion) == 0);
      SharedCacheLoadInfo eager = {}; SplitCacheMapStats eagerStats;
      assert(mapSplitCachePrivate(mainFile.c_str(), false, &eager, &eagerStats, auth, kSplitCacheSlideEager));
      assert(eagerStats.pagesWithChains == 7 && eagerStats.plainRebased == 17);
      assert(memcmp(lazyData.data(), (const void *)kData, lazyData.size()) == 0);
      assert(munmap((void *)kBase, kRegion) == 0);

      // Bad image headers are errors, not crashes.
      cache = mapLazy(mainFile, auth, &stats);
      const char *error = slideSplitCacheImagePages(cache, (const mach_header *)(kBase + 0x70000), nullptr);
      assert(error && strstr(error, "outside the mapped regions"));
      error = slideSplitCacheImagePages(cache, (const mach_header *)kBase, nullptr);
      assert(error && strstr(error, "no 64-bit Mach-O header"));
      assert(slideSplitCacheImagePages(cache, nullptr, nullptr) != nullptr);

      // The state is per process: a child slides B, and the parent still finds B's page unprocessed.
      slide(cache, 'A');
      fflush(stdout);
      pid_t pid = fork(); assert(pid >= 0);
      if (pid == 0) { SplitCacheMapStats s = slide(cache, 'B'); _exit(s.pagesWithChains == 1 ? 0 : 1); }
      int status = 0; assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
      assert(pageIsOnDisk(1));
      stats = slide(cache, 'B'); assert(stats.pagesWithChains == 1);
      printf("RESULT ok\\n");
      return 0;
    }
  CPP
  # Each mutant removes one rule of the runtime from the extracted source; the scenario that guards the rule must then fail.
  MUTANTS = {
    'processed-page test of the image slider' => [SKIP_TEST, 'false'],
    'run grouping stops at a processed page' => ['while ( (page < limit) && !isSkipPage(page) ) ++page;', 'while ( page < limit ) ++page;'],
    'an eager mapping drops the lazy state' => ['sSplitLazy.adoptFrom(nextLazy);', 'if ( nextLazy.active ) sSplitLazy.adoptFrom(nextLazy);'],
    'the pages of GOT slots are slid at map time' => ['if ( (error == nullptr) && mappedCache->hasPatchInfoV4() ) {', 'if ( false ) {'],
    'PAC is checked when a lazy mapping maps' => ['if ( (policy.mode != kSplitCacheAuthLeaveAlone) && ((error = splitCachePointerAuthError()) != nullptr) ) {', 'if ( false ) {'],
  }.freeze
  build = lambda do |name, text|
    File.write("#{dir}/test.cpp", text)
    failed_build = SplitCacheHarness.compile(root, dir, ['-fsanitize=address,undefined'])
    abort failed_build if failed_build
    FileUtils.mv("#{dir}/test", "#{dir}/#{name}")
  end
  build.call('test-real', source)
  MUTANTS.each_with_index do |(label, (from, to)), i|
    abort "the code to mutate is gone: #{label}" unless source.scan(from).size == 1
    build.call("test-mutant#{i}", source.sub(from, to))
  end

  failures = 0
  [['plain', []], ['data-const', ['--data-const']]].each do |label, flags|
    fixture = "#{dir}/#{label}"
    out, st = Open3.capture2e('python3', '-I', "#{root}/tests/gen-closure-scan-fixture.py", fixture, *flags)
    abort out unless st.success?
  end
  out, st = Open3.capture2e('python3', '-I', "#{root}/tests/gen-split-cache-fixture.py", "#{dir}/patch-owned", '--variant', 'patch_owned')
  abort out unless st.success?
  auxv_no_pac = "#{dir}/auxv-no-pac"
  File.binwrite(auxv_no_pac, [16, 3, 0, 0].pack('Q*'))
  run = lambda do |label, binary, fixture, mode, expected, *extra|
    out, st = Open3.capture2e("#{dir}/#{binary}", "#{dir}/#{fixture}", mode, auth, *extra)
    result = out[/^RESULT .*$/]
    good = case expected
           when Regexp then result =~ expected
           when :fails then !(st.success? && result == 'RESULT ok')
           else st.success? && result == expected
           end
    puts "#{good ? 'ok  ' : 'FAIL'} #{label} (#{result || 'no result, exit status ' + st.exitstatus.to_s})"
    unless good
      failures += 1
      puts out.lines.last(8).join
    end
  end
  run.call("lazy slide, #{auth} mode, DATA_CONST mapping", 'test-real', 'data-const', 'full', 'RESULT ok')
  run.call("lazy slide, #{auth} mode, writable data mapping", 'test-real', 'plain', 'full-rw', 'RESULT ok')
  run.call('DATA_CONST disabled: the caller made the mapping writable and sliding keeps it so', 'test-real', 'data-const', 'dataconst-off', 'RESULT ok')
  run.call('a segment of an unprocessed page followed by a processed one slides only the first', 'test-real', 'data-const', 'grouping', 'RESULT ok')
  run.call('an eager mapping over a partly slid lazy one has nothing to slide', 'test-real', 'data-const', 'stale', 'RESULT ok')
  run.call('a GOT slot in an image-owned page is slid at map time, and its owner does not slide it again', 'test-real', 'patch-owned', 'gotpage', 'RESULT ok')
  run.call('a lazy mapping that must sign is refused at map time on a host without PAC', 'test-real', 'data-const', 'nopac', 'RESULT ok', auxv_no_pac)
  run.call('mutation probe: without the processed-page test the second owner of a shared page fails', 'test-mutant0', 'data-const', 'mutant', /RESULT .*outside the cache region/)
  { 1 => 'grouping', 2 => 'stale', 4 => 'nopac' }.each do |i, mode|
    run.call("mutation probe: #{MUTANTS.keys[i]} is caught", "test-mutant#{i}", 'data-const', mode, :fails, *(auxv_no_pac if mode == 'nopac'))
  end
  run.call("mutation probe: #{MUTANTS.keys[3]} is caught", 'test-mutant3', 'patch-owned', 'gotpage', :fails)
  abort "#{failures} lazy slide scenario(s) failed" unless failures.zero?
  puts 'PASS split cache lazy slide: global pages at map time, image pages once, equal to the eager mapper, mutation caught'
end
