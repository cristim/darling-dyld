# _dyld_swift_optimizations_version() must return 1 only when DARLING_DYLD_SWIFT_TABLES is 1 or shadow AND the shared cache
# overridden flag is true, else 0 (Swift reads it once and later skips cache sections only while nothing is overridden).
# Compiles include/swift-optimizations-version.h and checks the 4 combinations (switch off/on x flag false/true) for both
# on values, plus the env value parsing, and that dyldAPIs.cpp feeds the rule from the switch and the flag.
# Usage: ruby tests/swift-optimizations-version.rb [checkout]
require 'tmpdir'
require 'open3'
root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
api = File.read("#{root}/src/dyldAPIs.cpp")
api.include?('swiftOptimizationsVersion(dyld::gSwiftTablesMode, overridden)') or abort 'dyldAPIs.cpp does not apply the rule to the switch'
api.include?('const bool overridden = dyld::gSharedCacheOverridden;') or abort 'dyldAPIs.cpp does not read the overridden flag'
dyld = File.read("#{root}/src/dyld2.cpp")
dyld.include?('gSwiftTablesMode = swiftTablesModeFromEnv(&keyEqualsValue[26]);') or abort 'dyld2.cpp does not read DARLING_DYLD_SWIFT_TABLES'

Dir.mktmpdir('swift-optimizations-version-') do |dir|
  File.write("#{dir}/t.cpp", <<~CPP)
    #include <stdio.h>
    #include "swift-optimizations-version.h"
    static int bad = 0;
    static void want(const char* env, bool flag, uint32_t expect) {
      uint32_t got = swiftOptimizationsVersion(swiftTablesModeFromEnv(env), flag);
      if ( got != expect ) { printf("FAIL: switch=%s flag=%d: got %u, want %u\\n", env ? env : "(unset)", flag, got, expect); bad = 1; }
    }
    int main() {
      const char* off[] = { nullptr, "0", "", "off", "2", "SHADOW" };
      for ( const char* e : off ) { want(e, false, 0); want(e, true, 0); }
      const char* on[] = { "1", "shadow" };
      for ( const char* e : on ) { want(e, false, 0); want(e, true, 1); }
      if ( !bad ) printf("ok: version is 1 only with the switch 1 or shadow and the overridden flag true\\n");
      return bad;
    }
  CPP
  out, ok = Open3.capture2e('clang++', '-std=c++17', '-Wno-everything', "-I#{root}/include", "#{dir}/t.cpp", '-o', "#{dir}/t")
  abort out unless ok.success?
  out, ok = Open3.capture2e("#{dir}/t")
  puts out
  abort 'swift optimizations version test failed' unless ok.success?
end
