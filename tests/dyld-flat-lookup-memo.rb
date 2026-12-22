# dlsym(RTLD_DEFAULT) memo (flatFindExportedSymbolMemo in src/dyld2.cpp). Extracts the real memo code and the real
# generation bumps from addImage, removeImage and ImageLoader::setHideExports, runs them against a fake image list with
# a first-image-wins flat lookup, and then proves the test can fail: each mutant of the source must make it fail.
# Mutants: no bump on add, no bump on remove, no bump on setHideExports, memo active before libSystem is initialized,
# and misses kept across a generation change (a dlopen that adds the symbol).
# Usage: ruby tests/dyld-flat-lookup-memo.rb [checkout]   (set TMPDIR to a scratch dir, ulimit -c 0)
require 'tmpdir'
require 'open3'
Encoding.default_external = Encoding::UTF_8
root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))

def run(root, mutation)
  dyld2 = File.read("#{root}/src/dyld2.cpp")
  loader = File.read("#{root}/src/ImageLoader.cpp")
  apis = File.read("#{root}/src/dyldAPIs.cpp")
  mutation&.call(dyld2, loader)
  memo = dyld2[/^struct FlatLookupMemoEntry \{.*?^bool flatFindExportedSymbolMemo\(.*?^\}/m] or abort 'flatFindExportedSymbolMemo missing'
  add_fn = dyld2[/^static void addImage\(ImageLoader\* image\)\n\{.*?^\}/m] or abort 'addImage missing'
  remove_fn = dyld2[/^void removeImage\(ImageLoader\* image\)\n\{.*?^\}/m] or abort 'removeImage missing'
  hide_fn = loader[/^void ImageLoader::setHideExports\(.*?^\}/m] or abort 'setHideExports missing'
  bump = ->(fn) { fn.lines.grep(/^\s*gFlatLookupGeneration\+\+;|^\s*dyld::gFlatLookupGeneration\+\+;/).join }
  dlsym_default = apis[/\tif \( handle == RTLD_DEFAULT \) \{\n.*?\n\t\t\}/m] or abort 'dlsym RTLD_DEFAULT branch missing'
  abort 'dlsym(RTLD_DEFAULT) does not use the memo' unless dlsym_default.include?('flatFindExportedSymbolMemo(underscoredName')
  Dir.mktmpdir('flat-memo-') do |dir|
    File.write("#{dir}/t.cpp", <<~CPP)
      #include <stdint.h>
      #include <stdio.h>
      #include <stdlib.h>
      #include <string.h>
      #include <string>
      #include <map>
      #include <vector>
      #include <unordered_map>
      typedef int OSSpinLock;
      static void OSSpinLockLock(OSSpinLock*) {}
      static void OSSpinLockUnlock(OSSpinLock*) {}
      #define OSSpinLockLock(x) OSSpinLockLock(x)
      struct ImageLoader {
        struct Symbol { int id; };
        std::map<std::string, Symbol> exports; bool hidden = false; std::string path;
      };
      struct all_image_infos { bool libSystemInitialized; };
      static all_image_infos sInfo;
      static std::vector<ImageLoader*> sAll;
      static int sWalks = 0;
      namespace dyld {
        uint64_t gFlatLookupGeneration = 0;
        static int sHelpers; static int* gLibSystemHelpers = &sHelpers;
        static all_image_infos* gProcessInfo = &sInfo;
        bool flatFindExportedSymbol(const char* name, const ImageLoader::Symbol** sym, const ImageLoader** image) {
          ++sWalks;
          for ( ImageLoader* i : sAll ) {
            if ( i->hidden ) continue;
            auto it = i->exports.find(name);
            if ( it != i->exports.end() ) { *sym = &it->second; *image = i; return true; }
          }
          return false;
        }
        #{memo}
        void fakeAdd(ImageLoader* image) {
          sAll.push_back(image);
        #{bump.(add_fn)}
        }
        void fakeRemove(ImageLoader* image) {
        #{bump.(remove_fn)}
          for ( size_t k = 0; k < sAll.size(); ++k ) if ( sAll[k] == image ) { sAll.erase(sAll.begin() + k); break; }
        }
        void fakeHide(ImageLoader* image, bool hide) {
          image->hidden = hide;
        #{bump.(hide_fn).gsub('dyld::', '')}
        }
      }
      using namespace dyld;
      static int failures = 0;
      #define CHECK(c, msg) do { if ( !(c) ) { printf("FAIL %s\\n", msg); ++failures; } } while (0)
      static const ImageLoader* look(const char* n, bool* found = NULL) {
        const ImageLoader::Symbol* s = NULL; const ImageLoader* im = NULL;
        bool f = flatFindExportedSymbolMemo(n, &s, &im);
        if ( found ) *found = f;
        return f ? im : NULL;
      }
      int main() {
        ImageLoader a, b, c; a.path = "a"; b.path = "b"; c.path = "c";
        a.exports["_both"] = {1}; b.exports["_both"] = {2}; b.exports["_onlyb"] = {3}; c.exports["_late"] = {4};
        fakeAdd(&a); fakeAdd(&b);
        // before libSystem is initialized nothing is memoized: every lookup walks
        sInfo.libSystemInitialized = false;
        sWalks = 0; look("_late"); look("_late");
        CHECK(sWalks == 2, "lookups before libSystem initialization must not be memoized");
        sInfo.libSystemInitialized = true;
        // hits and misses are served from the memo
        sWalks = 0; look("_both"); look("_both"); look("_nope"); look("_nope");
        CHECK(sWalks == 2, "a hit and a miss are each walked once");
        CHECK(look("_both") == &a, "first image in load order wins");
        CHECK(look("_onlyb") == &b, "symbol found in a later image");
        // a dlopen that adds the missing symbol invalidates the cached miss
        bool f = true; look("_late", &f); CHECK(!f, "miss before the add");
        fakeAdd(&c);
        CHECK(look("_late", &f) == &c && f, "a cached miss must not survive an image that adds the symbol");
        // a dlclose of the winning image invalidates the cached hit (no dangling image)
        CHECK(look("_both") == &a, "winner before the remove");
        fakeRemove(&a);
        CHECK(look("_both") == &b, "a cached hit must not survive the removal of its image");
        CHECK(look("_late") == &c, "other entries stay correct after a remove");
        // hiding an image's exports (dlopen RTLD_LOCAL) invalidates
        CHECK(look("_onlyb") == &b, "visible before hide");
        fakeHide(&b, true);
        CHECK(look("_onlyb", &f) == NULL && !f, "a cached hit must not survive setHideExports");
        fakeHide(&b, false);
        CHECK(look("_onlyb") == &b, "visible again after unhide");
        // more names than the memo holds still answer correctly
        for ( int k = 0; k < 20000; ++k ) { char n[32]; snprintf(n, sizeof n, "_n%d", k); b.exports[n] = {k}; }
        bool ok = true;
        for ( int pass = 0; pass < 2; ++pass )
          for ( int k = 0; k < 20000; ++k ) { char n[32]; snprintf(n, sizeof n, "_n%d", k); if ( look(n) != &b ) ok = false; }
        CHECK(ok, "lookups beyond the memo size");
        printf(failures ? "FAILED\\n" : "ok\\n");
        return failures != 0;
      }
    CPP
    out, st = Open3.capture2e('clang++', '-std=c++17', '-O1', '-Wno-deprecated-declarations', '-o', "#{dir}/t", "#{dir}/t.cpp")
    return [false, "compile: #{out}"] unless st.success?
    out, st = Open3.capture2e('timeout', '60', "#{dir}/t")
    [st.success?, out]
  end
end

ok, out = run(root, nil)
abort "baseline failed:\n#{out}" unless ok
puts 'ok   the memo agrees with the flat walk across add, remove, hide and initialization'

mutants = {
  'no invalidation on add' => ->(d, _l) { d.sub!(/^(\s+sAllImageOrders\.push_back\(order\);\n)\s+gFlatLookupGeneration\+\+;\n/, '\1') or abort 'mutant 1 did not apply' },
  'no invalidation on remove' => ->(d, _l) { d.sub!(/(void removeImage\(ImageLoader\* image\)\n\{\n.*?)\tgFlatLookupGeneration\+\+;\n/m, '\1') or abort 'mutant 2 did not apply' },
  'no invalidation on setHideExports' => ->(_d, l) { l.sub!("\tdyld::gFlatLookupGeneration++;\n", '') or abort 'mutant 3 did not apply' },
  'memoising before init' => ->(d, _l) { d.sub!(' || !gProcessInfo->libSystemInitialized', '') or abort 'mutant 4 did not apply' },
  'miss caching across a dlopen that adds the symbol' => ->(d, _l) {
    d.sub!("\t\tsFlatLookupMemo->clear();\n\t\tsFlatLookupMemoGeneration = generation;",
           "\t\tfor ( auto it = sFlatLookupMemo->begin(); it != sFlatLookupMemo->end(); ) it = (it->second.image != NULL) ? sFlatLookupMemo->erase(it) : std::next(it);\n\t\tsFlatLookupMemoGeneration = generation;") or abort 'mutant 5 did not apply'
  },
}
mutants.each do |name, m|
  killed, out = run(root, m)
  abort "mutant survived: #{name}" if killed
  abort "mutant failed to compile: #{out}" if out.start_with?("compile:")
  puts "ok   mutant killed: #{name} (#{out.lines.grep(/FAIL/).first.to_s.strip})"
end
