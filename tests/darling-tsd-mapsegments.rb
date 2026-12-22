# Compiles the real TSD block of ImageLoaderMachO::mapSegments() (the executable-segment rewrite) against stubs that
# count mprotect and icache-flush calls, and runs it on this ARM64 host: a clean segment must cost neither.
# usage: ruby tests/darling-tsd-mapsegments.rb REPO [--probes]
require 'tmpdir'
require 'open3'
Process.setrlimit(:CORE, 0)   # mutation probes crash on purpose; no core files (inherited by every child)

root = File.realpath(ARGV.fetch(0))
abort 'needs an ARM64 host' unless RbConfig::CONFIG['host_cpu'] =~ /aarch64|arm64/
BLOCK_RE = /^#if defined\(__aarch64__\) \|\| defined\(__arm64__\)\n\t\t\tif \( \(protection & PROT_EXEC\).*?^#endif\n/m
PROBES = [
  ['mask weakened', 'dyld3/DarlingTSDIslands.h', 'kMRSRegisterMask = 0xFFFFFFE0U', 'kMRSRegisterMask = 0xFFFFFC00U'],
  ['scan always true', 'dyld3/DarlingTSDIslands.cpp', 'return hit != 0;', 'return hit != 0 || true;'],
  ['clear_cache without rewrite', 'src/ImageLoaderMachO.cpp', 'if (rewritten > 0)', 'if (true)'],
  ['read gate removed', 'src/ImageLoaderMachO.cpp', '(protection & PROT_READ) == 0 ||', 'false ||'],
  ['scan skipped', 'src/ImageLoaderMachO.cpp', 'dyld3::darling_tsd::containsTPIDRRORead((const uint32_t*)loadAddress, size / sizeof(uint32_t))', 'true'],
].freeze

def run_all(root, overrides)
  src = lambda { |f| overrides[f] || File.read("#{root}/#{f}") }
  block = src.call('src/ImageLoaderMachO.cpp')[BLOCK_RE] or abort 'mapSegments TSD block missing'
  ok = false
  out = nil
  Dir.mktmpdir('darling-tsd-mapseg-') do |dir|
    Dir.mkdir("#{dir}/dyld3")
    %w[DarlingTSDIslands.h DarlingTSDIslands.cpp].each { |f| File.write("#{dir}/dyld3/#{f}", src.call("dyld3/#{f}")) }
    File.write("#{dir}/test.cpp", <<~CPP)
      #include <stdint.h>
      #include <stdio.h>
      #include <string.h>
      #include <errno.h>
      #include <stdexcept>
      #include <sys/mman.h>
      #include <unistd.h>
      #include "dyld3/DarlingTSDIslands.h"
      static int gMprotect, gClear, gLastProt;
      static int stubMprotect(void* a, size_t l, int p) { ++gMprotect; gLastProt = p; return ::mprotect(a, l, p); }
      static void stubClear(char*, char*) { ++gClear; }
      static bool gForceScan;
      static int gScanCalls;
      namespace dyld3 { namespace darling_tsd {
        // lets a scenario reach the "scan said yes, nothing was rewritten" path, which real words cannot
        [[maybe_unused]] static bool stubScan(const uint32_t* w, size_t c) { ++gScanCalls; return gForceScan || containsTPIDRRORead(w, c); }
      } }
      #define containsTPIDRRORead stubScan
      #define mprotect stubMprotect
      #define __builtin___clear_cache stubClear
      extern "C" unsigned long sys_thread_get_native_tsd_slot_offset(void) { return 0x170; }
      namespace dyld { [[noreturn]] void throwf(const char* f, ...) { throw std::runtime_error(f); } }
      struct Fake {
        const char* getPath() { return "fake"; }
        void run(int protection, void* loadAddress, size_t size) {
      #{block}
        }
      };
      static int failures;
      #define CHECK(c) do { if ( !(c) ) { ++failures; fprintf(stderr, "FAIL line %d: %s\\n", __LINE__, #c); } } while (0)
      static void* segment(size_t page, const uint32_t* first, size_t n) {
        uint32_t* p = (uint32_t*)mmap(nullptr, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        for (size_t i = 0; i != page / 4; ++i) p[i] = 0xD503201FU;
        memcpy(p, first, n * 4);
        mprotect(p, page, PROT_READ | PROT_EXEC);
        gMprotect = gClear = gScanCalls = 0;
        return p;
      }
      int main() {
        const size_t page = (size_t)sysconf(_SC_PAGESIZE);
        const int rx = PROT_READ | PROT_EXEC;
        Fake f;
        { void* p = segment(page, nullptr, 0); f.run(rx, p, page);
          CHECK(gMprotect == 0 && gClear == 0); }
        { uint32_t lone = dyld3::darling_tsd::kMRSTPIDRRO | 9; void* p = segment(page, &lone, 1); f.run(rx, p, page);
          CHECK(gMprotect == 2 && gClear == 1 && gLastProt == rx && ((uint32_t*)p)[0] == (0xD53BD040U | 9)); }
        { uint32_t two[2] = { dyld3::darling_tsd::kMRSTPIDRRO | 9, 0x92400000U | (9 << 5) | 9 };
          void* p = segment(page, two, 2); f.run(rx, p, page);
          CHECK(gMprotect == 2 && gClear == 1 && (((uint32_t*)p)[1] & 0xFFC00000U) == 0xF9400000U); }
        { uint32_t lone = dyld3::darling_tsd::kMRSTPIDRRO | 9; void* p = segment(page, &lone, 1); f.run(PROT_READ, p, page);
          CHECK(gMprotect == 0 && gClear == 0); }
        { gForceScan = true; void* p = segment(page, nullptr, 0); f.run(rx, p, page); gForceScan = false;
          CHECK(gMprotect == 2 && gClear == 0 && gLastProt == rx); }
        // execute-only: never read before the writable pass, which still runs
        { uint32_t lone = dyld3::darling_tsd::kMRSTPIDRRO | 9; void* p = segment(page, &lone, 1); f.run(PROT_EXEC, p, page);
          CHECK(gScanCalls == 0 && gMprotect == 2 && gClear == 1 && gLastProt == PROT_EXEC); }
        { void* p = segment(page, nullptr, 0); f.run(PROT_EXEC, p, page);
          CHECK(gScanCalls == 0 && gMprotect == 2 && gClear == 0 && gLastProt == PROT_EXEC); }
        { void* p = segment(page, nullptr, 0); f.run(rx, p, page);
          CHECK(gScanCalls == 1); }
        printf(failures == 0 ? "PASS\\n" : "FAIL\\n");
        return failures != 0;
      }
    CPP
    out, status = Open3.capture2e('clang++', '-std=c++17', '-O1', '-Wall', '-Werror', '-I', dir, "#{dir}/test.cpp",
                                  "#{dir}/dyld3/DarlingTSDIslands.cpp", '-lpthread', '-o', "#{dir}/test")
    unless status.success?
      out = "build failed:\n#{out}"
      break
    end
    out, status = Open3.capture2e('timeout', '30', "#{dir}/test")
    ok = status.success? && out.include?('PASS')
  end
  [ok, out]
end

ok, out = run_all(root, {})
puts out
abort 'mapSegments TSD tests failed' unless ok
if ARGV.include?('--probes')
  killed = 0
  PROBES.each do |name, file, from, to|
    text = File.read("#{root}/#{file}")
    abort "probe text not found: #{name}" unless text.include?(from)
    ok, out = run_all(root, { file => text.sub(from) { to } })
    abort "probe does not compile: #{name}\n#{out}" if out.start_with?('build failed')
    puts "#{ok ? 'SURVIVED' : 'killed  '} #{name}"
    killed += 1 unless ok
  end
  puts "#{killed}/#{PROBES.size} probes killed"
  abort 'a probe survived' unless killed == PROBES.size
end
