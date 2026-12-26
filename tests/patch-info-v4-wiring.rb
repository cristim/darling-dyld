# How dyld2.cpp applies the patch info override: the actual overrideSplitCacheGotSlots (extracted from src/dyld2.cpp,
# with the cache, the images and halt stubbed, and the real allow-list code of SharedCacheRuntime.cpp behind it).
# Checks that the exporters are the disk images that loadPhase5 recorded as standing in for a cache image (and not an
# allow-listed one), that nothing runs without a cache, without version 4 patch info, without records or without a cache
# image in the process, that the symbols are looked up in the loaded image with dyld's own export lookup, that a second
# pass counts nothing twice, that a reader error halts with the exporter's name, and that exactly one summary line is
# printed per pass (always for an anomaly, otherwise only with the verbose mapping option) and that the verbose option adds one line per patched symbol. It also
# checks where the hook sits: in the bound notification that link() sends (under dyld's lock), before the add-image callbacks, and in neither initializer pass (those
# run after dlopen has released the lock). The reader and the signing are tested in tests/patch-info-v4-override.rb.
# Usage: ruby tests/patch-info-v4-wiring.rb [checkout]
require 'tmpdir'
require 'open3'
root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
dyld2 = File.read("#{root}/src/dyld2.cpp")
dyld2_h = File.read("#{root}/src/dyld2.h")
runtime = File.read("#{root}/dyld3/SharedCacheRuntime.cpp")
runtime_h = File.read("#{root}/dyld3/SharedCacheRuntime.h")
override_fn = dyld2[/^static struct \{[^}]*\} sSplitCachePatchTotals;.*?^static void overrideSplitCacheGotSlots\(\).*?^\}/m] or abort 'overrideSplitCacheGotSlots missing'
record_struct = dyld2_h[/^\tstruct DiskOverrideOfCacheImage \{.*?^\t\};/m] or abort 'DiskOverrideOfCacheImage missing'
verdicts_decl = dyld2[/^struct GotOverrideVerdicts \{.*?^static std::unordered_map<const ImageLoader\*, GotOverrideVerdicts>\* sGotOverrideVerdicts = nullptr;\nstatic std::unordered_map<const ImageLoader\*, GotOverrideVerdicts>& gotOverrideVerdicts\(\)\n\{.*?\n\}/m] or abort 'GotOverrideVerdicts missing'
remove_fn = dyld2[/^void removeImage\(ImageLoader\* image\)\n\{.*?^\}/m] or abort 'removeImage missing'
verdicts_clear = remove_fn[/^\tif \( sGotOverrideVerdicts != nullptr \)\n\t\tsGotOverrideVerdicts->clear\(\);/] or abort 'removeImage does not clear the GOT override verdicts'
allow_list = runtime[/^static const char\* const kSharedCacheServedOverDisk\[\].*?^bool sharedCachePathIsAllowListed\(.*?^\}/m] or abort 'allow-list code missing'
allow_decl = runtime_h[/^struct SharedCacheAllowList \{.*?^\};/m] or abort 'SharedCacheAllowList missing'

# The hook: in the bound notification that ImageLoader::link() sends once the closure is bound, before any callback runs (add-image callbacks and
# objc's mapped callback read and write the cache images' data), and not at the end of link(), after the callbacks.
link_fn = dyld2[/^void link\(ImageLoader\* image, bool forceLazysBound.*?^\}/m] or abort 'link missing'
notify_fn = dyld2[/^static void notifyBatch\(dyld_image_states state, bool preflightOnly\)\n\{.*?^\}/m] or abort 'notifyBatch missing'
# a dlopen's link() sends the bound notification; the links of the launch (linkingMainExecutable) send none, so they run the override at their end
abort 'link() runs the override after the bound notification has gone out' unless link_fn.scan('overrideSplitCacheGotSlots').size == 1 && link_fn =~ /if \( gLinkContext\.linkingMainExecutable \)\s*\n\s*overrideSplitCacheGotSlots\(\);/
hook = notify_fn.index('overrideSplitCacheGotSlots();') or abort 'the bound notification does not run the override'
abort 'the override is not before the callbacks' unless hook < notify_fn.index('notifyBatchPartial(')
abort 'the override is not limited to the bound notification' unless notify_fn[0...hook] =~ /state == dyld_image_state_bound\) && !preflightOnly/
abort 'notifyBatch: the call is not under #ifdef DARLING' unless notify_fn[0...hook].rindex('#ifdef DARLING') && notify_fn[hook..].index('#endif') < notify_fn.index('notifyBatchPartial(')
loader = File.read("#{root}/src/ImageLoader.cpp")
loader_link = loader[/^void ImageLoader::link\(.*?^\}/m] or abort 'ImageLoader::link missing'
steps = ['recursiveBindWithAccounting(', 'this->weakBind(', 'recursiveApplyInterposing(', 'recursiveMakeDataReadOnly(', 'notifyBatch(dyld_image_state_bound'].map { |t| loader_link.index(t) or abort "ImageLoader::link: #{t} missing" }
abort 'ImageLoader::link does not send the bound notification after the binds, weak binds and interposing' unless steps == steps.sort
init_main = dyld2[/^void initializeMainExecutable\(\)\n\{.*?^\}/m] or abort 'initializeMainExecutable missing'
run_init = dyld2[/^void runInitializers\(ImageLoader\* image\)\n\{.*?^\}/m] or abort 'runInitializers missing'
[['initializeMainExecutable', init_main], ['runInitializers', run_init]].each do |name, body|
  abort "#{name} calls overrideSplitCacheGotSlots without dyld's lock (dlopen releases it before the initializers)" if body.include?('overrideSplitCacheGotSlots')
end
# dyld has DYLD_INITIALIZER_SUPPORT=0 so file-scope std::{unordered_,}{map,set} constructors never run (max_load_factor stays 0.0f).
static_hash_globals = dyld2.scan(/^(?:static\s+)?std::(?:unordered_)?(?:map|set)<[^;]*;/m).reject { |d| d.match?(/\)\s*(?:const\s*)?\{/) }
abort "file-scope static std::(unordered_){map,set} by value in dyld2.cpp: #{static_hash_globals.inspect}" unless static_hash_globals.all? { |decl| decl.match?(/\*\s*s\w+\s*=\s*nullptr\s*;/) }
abort 'expected sGotOverrideVerdicts and sSplitCacheClassVerdicts pointer declarations' unless static_hash_globals.any? { |d| d.include?('sGotOverrideVerdicts') } && static_hash_globals.any? { |d| d.include?('sSplitCacheClassVerdicts') }
puts 'ok   the override runs in the bound notification, before the callbacks, at launch from the links of the main program, and in neither initializer pass'

Dir.mktmpdir('patch-info-v4-wiring-') do |dir|
  File.write("#{dir}/test.cpp", <<~CPP)
    #include <stdint.h>
    #include <stddef.h>
    #include <stdarg.h>
    #include <string.h>
    #include <stdio.h>
    #include <stdlib.h>
    #include <string>
    #include <vector>
    #include <map>
    #include <unordered_map>
    #include <set>
    #include <unordered_set>
    #include <stdexcept>
    extern "C" { void *_NSConcreteStackBlock[32]; void *_NSConcreteGlobalBlock[32];
                 void _Block_object_assign(void*, const void*, const int) {}
                 void _Block_object_dispose(const void*, const int) {} }
    static int failures = 0;
    #define CHECK(cond) do { if (!(cond)) { printf("FAIL line %d: %s\\n", __LINE__, #cond); ++failures; } } while (0)
    struct DyldSharedCache;
    #include "#{root}/dyld3/DarlingCacheControl.cpp"
    namespace dyld3 {
      #{allow_decl}
      #{allow_list}
      struct SharedCacheLoadInfo { const struct ::DyldSharedCache* loadAddress; };
      // The adapters themselves are tested in darling-arm64e-adapters*.rb; here only what the override hands them and what it stores.
      namespace darling {
        const uint64_t kThunkBit = 1ull << 40;
        inline bool cpusubtypeIsArm64e(int subtype) { return subtype == 2; }
        inline uint64_t adaptedTarget(const char *symbol, uint64_t target, bool targetIsArm64e) { return targetIsArm64e ? target : target | kThunkBit; }
      }
    }
    struct mach_header { uint32_t cacheIndex = 0; int cpusubtype = 1; };   // cacheIndex: where the cache lists the image; cpusubtype: 2 = arm64e
    // The cache: which images it has, whether it has version 4 patch info, and what overridePatchGotSlots does.
    struct DyldSharedCache {
      struct PatchOverrideStats { uint64_t exports, slots, patched, unexplained, missingExports, missingSlots, nilClasses, plainSlots, plainPatched, plainUnexplained, plainMissing, plainClientsRunning; bool alreadyApplied; };
      enum { kPlainClientIgnore = 0, kPlainClientPatch = 1, kPlainClientRunning = 2 };
      typedef void (*DataConstLogFunc)(const char*, ...);
      bool patchInfo = true;
      std::string arch = "arm64e";
      const char *archName() const { return arch.c_str(); }
      std::vector<std::string> images = {"/usr/lib/libSystem.B.dylib", "/usr/lib/system/libsystem_kernel.dylib", "/usr/lib/system/libsystem_c.dylib", "/usr/lib/libz.1.dylib", "/usr/lib/system/libsystem_malloc.dylib", "/usr/lib/system/libsystem_platform.dylib"};
      mutable std::vector<uint32_t> calls; mutable std::set<uint32_t> applied;
      std::map<uint32_t, std::vector<uint32_t>> reExports;
      const char *error = nullptr;                 // what overridePatchGotSlots returns for index 2
      bool hasPatchInfoV4() const { return patchInfo; }
      const char *getIndexedImagePath(uint32_t i) const { return images[i].c_str(); }
      bool findMachHeaderImageIndex(const mach_header *mh, uint32_t &index) const { index = mh->cacheIndex; return true; }
      void forEachReExportedImage(uint32_t i, void (^handler)(uint32_t)) const {
        auto it = reExports.find(i);
        if (it == reExports.end()) return;
        for (uint32_t child : it->second) handler(child);
      }
      // Every image of the cache is a client of every exporter, with one plain location per symbol. Symbols the exporter has in its GOT: two the loaded
      // image defines and one it does not; index 4 has two unexplained slots, and index 5 only a refused plain location, per client to patch.
      const char *overridePatchGotSlots(uint32_t index, bool (^resolve)(const char *symbol, uint64_t *address), int (^clientAction)(uint32_t), DataConstLogFunc logFunc, PatchOverrideStats *s) const {
        calls.push_back(index); logOn.push_back(logFunc != nullptr); actionNull.push_back(clientAction == nullptr);
        memset(s, 0, sizeof *s);
        const bool wasApplied = applied.count(index) != 0;
        if (wasApplied) { s->alreadyApplied = true; if (!clientAction) return nullptr; }
        else { if (index == 2 && error) return error; applied.insert(index); }
        uint64_t patchClients = 0;
        if (clientAction) for (uint32_t c = 0; c < images.size(); ++c) { const int a = clientAction(c); patchClients += a == kPlainClientPatch; if (a == kPlainClientRunning && !wasApplied) ++s->plainClientsRunning; }
        patchedClients.push_back(patchClients);
        if (clientAction) { actionsOf.emplace_back(); for (uint32_t c = 0; c < images.size(); ++c) actionsOf.back().push_back(clientAction(c)); }
        if (index == 5) { if (!wasApplied) { s->exports = 1; s->slots = 1; s->patched = 1; } s->plainSlots = 2 * patchClients; s->plainPatched = patchClients; s->plainUnexplained = patchClients; return nullptr; }
        if (index == 4) { if (!wasApplied) { s->exports = 1; s->slots = 2; s->unexplained = 2; } s->plainSlots = patchClients; s->plainUnexplained = patchClients; return nullptr; }
        // the real reader hands out the same pointer into the cache's string table for an export on every call
        std::vector<const char *> names;
        if (extraFirst) for (const std::string &extra : extraNames) names.push_back(extra.c_str());
        for (const char *base : {"_open", "_close", "_nosuchsymbol"}) names.push_back(base);
        if (!extraFirst) for (const std::string &extra : extraNames) names.push_back(extra.c_str());
        for (const char *name : names) {
          uint64_t address = 0;
          if (wasApplied && patchClients == 0) break;
          const bool found = resolve(name, &address);
          if (found) { lastAddress[name] = address; lastAddressByIndex[index][name] = address; } else failed.push_back(name);
          if (!wasApplied) { ++s->exports; s->slots += 2; if (found) s->patched += 2; else { ++s->missingExports; s->missingSlots += 2; } }
          s->plainSlots += patchClients; (found ? s->plainPatched : s->plainMissing) += patchClients;
        }
        return nullptr;
      }
      const char *patchExportsNotCovered(uint32_t, bool (^covered)(const char *, uint32_t), bool *anyKept) const {
        ++coverageChecks;
        *anyKept = false;
        for (const char *name : {"_open", "_close", "_nosuchsymbol"}) if (!covered(name, 0)) { *anyKept = true; break; }
        if (!*anyKept && !covered("_OBJC_CLASS_$_Unseen", nonKind8Class ? 0 : 8)) *anyKept = true;
        return nullptr;
      }
      bool nonKind8Class = false;
      mutable unsigned coverageChecks = 0;
      mutable std::vector<std::vector<int>> actionsOf;   // per call: the verdict for every image of the cache
      bool extraFirst = false; std::vector<std::string> extraNames; mutable std::vector<std::string> failed; bool failedHas(const char *n) const { for (const std::string &f : failed) if (f == n) return true; return false; } mutable std::map<std::string, uint64_t> lastAddress; mutable std::map<uint32_t, std::map<std::string, uint64_t>> lastAddressByIndex; mutable std::vector<bool> logOn, actionNull; mutable std::vector<uint64_t> patchedClients;
    };
    struct ImageLoader {
      struct LinkContext { bool verboseMapping = false; bool linkingMainExecutable = false; };
      std::string install, path; bool inCache = false; bool neverUnload = false; mach_header header;
      std::map<std::string, uintptr_t> exports; std::map<std::string, const ImageLoader*> reexportedFrom;
      void setNeverUnload() { neverUnload = true; }
      std::vector<const ImageLoader*> reExports; mutable unsigned resolverLookups = 0;
      void forEachReExportDependent(void (^callback)(const ImageLoader*, bool&)) const { bool stop = false; for (const ImageLoader* d : reExports) { callback(d, stop); if (stop) break; } }
      const char *getInstallPath() const { return install.c_str(); }
      const char *getPath() const { return path.c_str(); }
      bool inSharedCache() const { return inCache; }
      const mach_header *machHeader() const { return &header; }
      // the real lookup is ImageLoader::findExportedSymbolAddress (searchReExports, resolvers run for a GOT pointer)
      bool findExportedSymbolAddress(const LinkContext &, const char *name, const ImageLoader *requestor, int ordinal, bool runResolver, const ImageLoader **foundIn, uintptr_t *address) const {
        if (requestor != nullptr || ordinal != -1) return false;
        resolverLookups += runResolver;
        auto it = exports.find(name); if (it == exports.end()) return false;
        auto via = reexportedFrom.find(name);
        *foundIn = via == reexportedFrom.end() ? this : via->second; *address = it->second; return true;
      }
    };
    namespace dyld {
      #{record_struct}
      ImageLoader::LinkContext gLinkContext;
      dyld3::SharedCacheLoadInfo sSharedCacheLoadInfo = {nullptr};
      std::vector<ImageLoader*> sAllImages;
      void* sNotifyObjCMapped = nullptr;
      ImageLoader* sMainExecutable = nullptr;
      std::vector<DiskOverrideOfCacheImage> sDiskOverridesOfCacheImages;
      std::vector<std::string> logged;
      struct { bool libSystemInitialized = false; } processInfo; auto* gProcessInfo = &processInfo;   // false: the launch, where no verdict is kept
      #{verdicts_decl}
      static void removeImageVerdicts() { #{verdicts_clear} }   // the statement of removeImage, from its own text
      void log(const char *format, ...) { char buffer[512]; va_list a; va_start(a, format); vsnprintf(buffer, sizeof buffer, format, a); va_end(a); logged.push_back(buffer); }
      const char *mkstringf(const char *format, ...) { static char buffer[512]; va_list a; va_start(a, format); vsnprintf(buffer, sizeof buffer, format, a); va_end(a); return buffer; }
      void halt(const char *message) { throw std::runtime_error(message); }
      #{override_fn}
    }
    using namespace dyld;

    static ImageLoader *image(const char *install, bool inCache = false) {
      ImageLoader *i = new ImageLoader; i->install = install; i->path = std::string("/prefix") + install; i->inCache = inCache;
      for (uint32_t n = 0; n != DyldSharedCache().images.size(); ++n) if (DyldSharedCache().images[n] == install) i->header.cacheIndex = n;
      i->exports = {{"_open", 0x1000}, {"_close", 0x2000}}; return i;   // _nosuchsymbol is not exported
    }
    // a disk image standing in for cache image `index`, as loadPhase5 records it
    static void shadow(const char *install, uint32_t index) { ImageLoader *i = image(install); sAllImages.push_back(i); sDiskOverridesOfCacheImages.push_back({i, index}); }
    static void reset(DyldSharedCache &cache) { sAllImages.clear(); sDiskOverridesOfCacheImages.clear(); cache.calls.clear(); cache.applied.clear(); cache.reExports.clear(); cache.lastAddress.clear(); cache.lastAddressByIndex.clear(); cache.failed.clear(); cache.extraNames.clear(); cache.extraFirst = false; delete sSplitCacheClassVerdicts; sSplitCacheClassVerdicts = nullptr; delete sGotOverrideVerdicts; sGotOverrideVerdicts = nullptr; processInfo.libSystemInitialized = false; gLinkContext.linkingMainExecutable = false; sNotifyObjCMapped = nullptr; cache.logOn.clear(); cache.actionNull.clear(); cache.patchedClients.clear(); cache.actionsOf.clear(); cache.coverageChecks = 0; cache.nonKind8Class = false; sReplacedKeepsExports.clear(); sCacheImagesSeen.clear(); sCacheExportersDone.clear(); sCacheExporterStandIn.clear(); sCacheImagesLoaded.clear(); cache.error = nullptr; cache.patchInfo = true; cache.arch = "arm64e"; logged.clear(); }
    static unsigned summaries() { unsigned n = 0; for (const std::string &l : logged) n += l.find("split cache GOT override: patched=") != std::string::npos; return n; }

    int main() {
      DyldSharedCache cache;
      // --- no cache, no patch info, no records, no cache image in the process: nothing is touched, not even a lookup ---
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1); sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      overrideSplitCacheGotSlots();
      CHECK(cache.calls.empty() && logged.empty());
      sSharedCacheLoadInfo.loadAddress = &cache;
      cache.patchInfo = false;
      overrideSplitCacheGotSlots();
      CHECK(cache.calls.empty() && logged.empty());
      cache.patchInfo = true;
      sDiskOverridesOfCacheImages.clear();
      overrideSplitCacheGotSlots();
      CHECK(cache.calls.empty() && logged.empty());                       // nothing is shadowed
      reset(cache); shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      overrideSplitCacheGotSlots();
      CHECK(cache.calls.empty() && logged.empty());                       // no image of the cache is loaded: nothing to fix, no mapping is touched

      // --- the exporters are the recorded disk images; an allow-listed cache path is never overridden ---
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      shadow("/usr/lib/libz.1.dylib", 3);
      overrideSplitCacheGotSlots();
      CHECK(cache.calls == std::vector<uint32_t>{1});
      CHECK(cache.lastAddress.size() == 2 && cache.lastAddress["_open"] == (0x1000 | dyld3::darling::kThunkBit) && cache.lastAddress["_close"] == (0x2000 | dyld3::darling::kThunkBit));   // the loaded image's addresses, through the adapters for a plain exporter
      CHECK(logged.empty());                                              // a symbol Darling lacks is normal: no line without the verbose mapping option

      // --- a second pass (the next link) does not count the same exporter twice, a new one is added ---
      shadow("/usr/lib/libSystem.B.dylib", 0);
      overrideSplitCacheGotSlots();
      CHECK((cache.calls == std::vector<uint32_t>{1, 1, 0}));
      CHECK(logged.empty());

      // --- an anomaly (slots refused for their encoding or kind) is always reported, once, with the cumulative totals ---
      shadow("/usr/lib/system/libsystem_malloc.dylib", 4);
      overrideSplitCacheGotSlots();
      // libz was seen by the first pass: a stand-in that appears later leaves its plain locations alone; each replaced image is a client too
      CHECK(summaries() == 1 && logged.size() == 1 && logged[0].find("patched=8 missing=4 unexplained=2 nilClasses=0 plain-patched=12 plain-missing=6 plain-unexplained=1") != std::string::npos);
      logged.clear();
      overrideSplitCacheGotSlots();
      CHECK(logged.empty());                                              // nothing new, nothing to say
      CHECK(cache.actionNull.back());                                     // an exporter that is done and no new client: not even the plain check is asked for
      // a dlopen loads a cache image (libsystem_c, index 2) and a stand-in for libsystem_platform (index 5): the new image and the replaced one are patched for every
      // exporter, the old ones included, before they run; a plain location refused for its encoding is an anomaly too, even when no GOT slot is
      cache.calls.clear(); cache.patchedClients.clear(); cache.actionNull.clear();
      sAllImages.push_back(image("/usr/lib/system/libsystem_c.dylib", true));
      shadow("/usr/lib/system/libsystem_platform.dylib", 5);
      overrideSplitCacheGotSlots();
      CHECK((cache.calls == std::vector<uint32_t>{1, 0, 4, 5}) && (cache.patchedClients == std::vector<uint64_t>{2, 2, 2, 2}));   // libsystem_c and the image libsystem_platform replaces
      CHECK(summaries() == 1 && logged.size() == 1 && logged[0].find("patched=9 missing=4 unexplained=2 nilClasses=0 plain-patched=22 plain-missing=10 plain-unexplained=5") != std::string::npos);
      logged.clear();
      // the images seen are not patched again, however many passes
      cache.calls.clear(); cache.actionNull.clear();
      overrideSplitCacheGotSlots();
      CHECK((cache.actionNull == std::vector<bool>{true, true, true, true}) && logged.empty());
      // under the verbose mapping option a stand-in that comes after the images ran says how many keep the cache's pointers
      gLinkContext.verboseMapping = true; logged.clear();
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      sDiskOverridesOfCacheImages.pop_back(); sDiskOverridesOfCacheImages.erase(sDiskOverridesOfCacheImages.begin());   // keep only a new exporter: libSystem.B
      cache.applied.erase(0);
      sCacheExportersDone[0] = false;
      overrideSplitCacheGotSlots();
      { unsigned running = 0; for (const std::string &l : logged) running += l.find("5 cache image(s) seen by an earlier pass keep the cache's own pointers to its exports (the clients seen earlier: 2 loaded, 3 replaced)") != std::string::npos; CHECK(running == 1); }
      gLinkContext.verboseMapping = false;

      // --- a launch with an inserted library: nothing has run between its passes, so a stand-in that a later link() brings in patches the
      // plain locations of the images that an earlier pass saw (after the launch the same pass leaves them alone); the exporter that is
      // done is entered again only for the clients that are new, which here is the image the new stand-in replaces ---
      for (bool launching : {true, false}) {
        reset(cache); gLinkContext.linkingMainExecutable = launching;
        sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
        shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
        overrideSplitCacheGotSlots();                                      // link(main): libz is loaded, exporter 1 is new
        cache.calls.clear(); cache.patchedClients.clear(); cache.actionNull.clear();
        shadow("/usr/lib/system/libsystem_c.dylib", 2);
        overrideSplitCacheGotSlots();                                      // link(inserted library) brings in exporter 2
        CHECK(cache.calls == (std::vector<uint32_t>{1, 2}));
        CHECK(cache.patchedClients == (launching ? std::vector<uint64_t>{1, 3} : std::vector<uint64_t>{1, 1}));   // the image that exporter 2 replaces is a client too
        CHECK(cache.actionNull == (std::vector<bool>{false, false}));
        gLinkContext.linkingMainExecutable = false;
      }

      // --- while launching, an exporter that is done is entered only for the images that are new ---
      reset(cache); gLinkContext.linkingMainExecutable = true;
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      overrideSplitCacheGotSlots();
      cache.patchedClients.clear();
      sAllImages.push_back(image("/usr/lib/system/libsystem_c.dylib", true));        // a later link() of the launch loads a second cache image
      overrideSplitCacheGotSlots();
      CHECK(cache.patchedClients == (std::vector<uint64_t>{1}));
      gLinkContext.linkingMainExecutable = false;

      // --- a class that the launch pass found in another image stays there for a client that a dlopen brings in after objc registered ---
      reset(cache); gLinkContext.linkingMainExecutable = true;
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      ImageLoader *definer = image("/usr/lib/libdefiner.dylib"); definer->exports["_OBJC_CLASS_$_Moved"] = 0x4000; sAllImages.push_back(definer);
      cache.extraNames = {"_OBJC_CLASS_$_Moved"};
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress.count("_OBJC_CLASS_$_Moved") && !cache.failedHas("_OBJC_CLASS_$_Moved"));
      gLinkContext.linkingMainExecutable = false; sNotifyObjCMapped = (void *)1;
      sAllImages.push_back(image("/usr/lib/system/libsystem_c.dylib", true));      // the dlopen's new client
      cache.lastAddress.clear(); cache.patchedClients.clear(); cache.failed.clear();
      overrideSplitCacheGotSlots();
      CHECK(cache.patchedClients == (std::vector<uint64_t>{1}));                       // the done exporter is entered for the one new client
      CHECK(cache.lastAddress.count("_OBJC_CLASS_$_Moved") && !cache.failedHas("_OBJC_CLASS_$_Moved"));
      sNotifyObjCMapped = nullptr;

      // --- the verdict is per exporter: two stand-ins asked for the same class name (the same pointer), one defines it, one does not ---
      reset(cache); sNotifyObjCMapped = (void *)1;                                    // no fallback to other images: each answer is the stand-in's own
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      ImageLoader *definesIt = image("/usr/lib/system/libsystem_kernel.dylib"); definesIt->exports["_OBJC_CLASS_$_Shared"] = 0x5000;
      sAllImages.push_back(definesIt); sDiskOverridesOfCacheImages.push_back({definesIt, 1});
      shadow("/usr/lib/system/libsystem_c.dylib", 2);
      cache.extraNames = {"_OBJC_CLASS_$_Shared"};
      overrideSplitCacheGotSlots();
      { unsigned failures2 = 0; for (const std::string &f : cache.failed) failures2 += f == "_OBJC_CLASS_$_Shared"; CHECK(failures2 == 1 && cache.lastAddress.count("_OBJC_CLASS_$_Shared")); }
      sNotifyObjCMapped = nullptr;

      // --- the summary counts each class without a definer once, however many passes and clients meet it ---
      reset(cache); gLinkContext.verboseMapping = true;
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      ImageLoader *definer2 = image("/usr/lib/libdefiner.dylib"); definer2->exports["_OBJC_CLASS_$_Found"] = 0x4000; sAllImages.push_back(definer2);
      cache.extraNames = {"_OBJC_CLASS_$_Found", "_OBJC_CLASS_$_Gone"};
      overrideSplitCacheGotSlots();
      CHECK(summaries() == 1 && logged.back().find("nilClasses=1 ") != std::string::npos);
      logged.clear();
      gLinkContext.linkingMainExecutable = false;
      sAllImages.push_back(image("/usr/lib/system/libsystem_c.dylib", true));
      overrideSplitCacheGotSlots();
      CHECK(summaries() == 1 && logged.back().find("nilClasses=1 ") != std::string::npos);
      gLinkContext.verboseMapping = false;

      // --- the verbose mapping option: one line per patched symbol and the summary; none without it ---
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      ImageLoader *kernel = image("/usr/lib/system/libsystem_kernel.dylib"); kernel->exports["_nosuchsymbol"] = 0x3000;
      sAllImages.push_back(kernel); sDiskOverridesOfCacheImages.push_back({kernel, 1});
      overrideSplitCacheGotSlots();
      CHECK(logged.empty() && cache.calls.size() == 1);
      cache.applied.clear(); gLinkContext.verboseMapping = true;
      overrideSplitCacheGotSlots();
      unsigned patchedLines = 0; bool sawOpen = false;
      for (const std::string &l : logged) { patchedLines += l.rfind("dyld: patched ", 0) == 0; sawOpen |= l == "dyld: patched /usr/lib/system/libsystem_kernel.dylib _open -> /prefix/usr/lib/system/libsystem_kernel.dylib\\n"; }
      CHECK(patchedLines == 3 && sawOpen && summaries() == 1 && logged.size() == 4);
      logged.clear(); cache.applied.clear(); kernel->exports.erase("_nosuchsymbol");
      overrideSplitCacheGotSlots();
      bool sawMissing = false; patchedLines = 0;
      for (const std::string &l : logged) { sawMissing |= l.find("_nosuchsymbol") != std::string::npos && l.find("does not export") != std::string::npos; patchedLines += l.rfind("dyld: patched ", 0) == 0; }
      CHECK(sawMissing && patchedLines == 2 && summaries() == 1);
      gLinkContext.verboseMapping = false;

      // --- an objc class the stand-in lacks is looked for in other images only until objc has registered: then a cache image's uses must not move ---
      for (int registered = 0; registered < 2; ++registered) {
        reset(cache); sNotifyObjCMapped = registered ? (void *)1 : nullptr;
        sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
        shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
        ImageLoader *classDefiner = image("/usr/lib/libdefiner.dylib"); classDefiner->exports["_OBJC_CLASS_$_Moved"] = 0x4000; sAllImages.push_back(classDefiner);
        cache.extraNames = {"_OBJC_CLASS_$_Moved"};
        overrideSplitCacheGotSlots();
        if (registered) CHECK(cache.lastAddress.count("_OBJC_CLASS_$_Moved") == 0 && cache.failedHas("_OBJC_CLASS_$_Moved") && cache.lastAddress.count("_open") == 1);   // the class stays (nil or the cache's)
        else CHECK(cache.lastAddress["_OBJC_CLASS_$_Moved"] == 0x4000);                                                                                                  // before registration it moves to the definer
      }
      sNotifyObjCMapped = nullptr;

      // --- an export that is not in the stand-in is taken from the siblings that its umbrella re-exports (Darling's reallocf is in libsystem_c, not libsystem_malloc) ---
      // the stand-in (cache image 1) lacks _close; libSystem.B re-exports it, a sibling defining _close, and a sibling that does not
      auto familyCase = [&](bool umbrellaInCache, ImageLoader *sibling, ImageLoader *other) {
        reset(cache);
        sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
        ImageLoader *standIn = image("/usr/lib/system/libsystem_malloc.dylib"); standIn->exports.erase("_close"); other->exports.clear();
        ImageLoader *umbrella = image("/usr/lib/libSystem.B.dylib"); umbrella->inCache = umbrellaInCache;
        umbrella->reExports = {other, standIn, sibling};
        sAllImages.push_back(sibling); sAllImages.push_back(other); sAllImages.push_back(umbrella); sAllImages.push_back(standIn);
        sDiskOverridesOfCacheImages.push_back({standIn, 1});
        overrideSplitCacheGotSlots();
      };
      const uint64_t tk = dyld3::darling::kThunkBit;
      auto sibling = [&](const char *install, uintptr_t close) { ImageLoader *i = image(install); i->exports = {{"_close", close}}; return i; };
      familyCase(false, sibling("/usr/lib/system/libsystem_c.dylib", 0x5000), image("/usr/lib/system/libsystem_info.dylib"));
      CHECK(cache.lastAddress.size() == 2 && cache.lastAddress["_open"] == (0x1000 | tk));
      CHECK(cache.lastAddress["_close"] == (0x5000 | tk));                                    // the sibling's definition
      CHECK(logged.empty());
      gLinkContext.verboseMapping = true;
      familyCase(false, sibling("/usr/lib/system/libsystem_c.dylib", 0x5000), image("/usr/lib/system/libsystem_info.dylib"));
      bool sawSibling = false; for (const std::string &l : logged) sawSibling |= l == "dyld: patched /usr/lib/system/libsystem_malloc.dylib _close -> /prefix/usr/lib/system/libsystem_c.dylib\\n";
      CHECK(sawSibling);                                                                      // the line names the image that defines it
      gLinkContext.verboseMapping = false;
      // the stand-in's own definition wins over a sibling's
      { familyCase(false, sibling("/usr/lib/system/libsystem_c.dylib", 0x5000), image("/usr/lib/system/libsystem_info.dylib"));
        sAllImages.back()->exports["_close"] = 0x2222; cache.applied.clear(); cache.lastAddress.clear(); overrideSplitCacheGotSlots();
        CHECK(cache.lastAddress["_close"] == (0x2222 | tk)); }
      // two siblings define the symbol: the first in the umbrella's re-export order wins, as in dyld's own override
      { familyCase(false, sibling("/usr/lib/system/libsystem_c.dylib", 0x5000), image("/usr/lib/system/libsystem_info.dylib"));
        ImageLoader *umbrella = nullptr, *first = nullptr; for (ImageLoader *i : sAllImages) { if (i->install == "/usr/lib/libSystem.B.dylib") umbrella = i; if (i->install == "/usr/lib/system/libsystem_info.dylib") first = i; }
        first->exports["_close"] = 0x6000; cache.applied.clear(); cache.lastAddress.clear(); overrideSplitCacheGotSlots();
        CHECK(cache.lastAddress["_close"] == (0x6000 | tk));                                  // libsystem_info is listed before libsystem_c
        std::swap(umbrella->reExports[0], umbrella->reExports[2]); cache.applied.clear(); cache.lastAddress.clear(); overrideSplitCacheGotSlots();
        CHECK(cache.lastAddress["_close"] == (0x5000 | tk)); }
      // only an umbrella that re-exports the stand-in counts: with the umbrella no longer re-exporting it, nothing is borrowed
      familyCase(false, sibling("/usr/lib/system/libsystem_c.dylib", 0x5000), image("/usr/lib/system/libsystem_info.dylib"));
      cache.applied.clear(); cache.lastAddress.clear();
      for (ImageLoader *i : sAllImages) if (i->install == "/usr/lib/libSystem.B.dylib") i->reExports.erase(i->reExports.begin() + 1);
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress.size() == 1 && cache.lastAddress.count("_close") == 0);         // the cache keeps its pointer
      // a sibling or an umbrella that is a cache image is never a source (the cache's own definition is what is already there)
      { ImageLoader *c = sibling("/usr/lib/system/libsystem_c.dylib", 0x5000); c->inCache = true; familyCase(false, c, image("/usr/lib/system/libsystem_info.dylib")); }
      CHECK(cache.lastAddress.count("_close") == 0);
      familyCase(true, sibling("/usr/lib/system/libsystem_c.dylib", 0x5000), image("/usr/lib/system/libsystem_info.dylib"));
      CHECK(cache.lastAddress.count("_close") == 0);

      // --- one pass, two stand-ins: the siblings found for the first are not the second's (it has no umbrella) ---
      { reset(cache); sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
        ImageLoader *standA = image("/usr/lib/system/libsystem_malloc.dylib"); standA->exports.erase("_close");
        ImageLoader *standB = image("/usr/lib/system/libsystem_c.dylib"); standB->exports.erase("_close");
        ImageLoader *sib = sibling("/usr/lib/system/libsystem_info.dylib", 0x5000);
        ImageLoader *umbrella = image("/usr/lib/libSystem.B.dylib"); umbrella->reExports = {standA, sib};
        for (ImageLoader *i : {sib, umbrella, standA, standB}) sAllImages.push_back(i);
        sDiskOverridesOfCacheImages.push_back({standA, 1}); sDiskOverridesOfCacheImages.push_back({standB, 2});
        gLinkContext.verboseMapping = true;
        overrideSplitCacheGotSlots();
        gLinkContext.verboseMapping = false;
        bool aGotClose = false, bGotClose = false;
        for (const std::string &l : logged) { aGotClose |= l.find("libsystem_malloc.dylib _close ->") != std::string::npos; bGotClose |= l.find("libsystem_c.dylib _close ->") != std::string::npos; }
        CHECK(aGotClose && !bGotClose); }

      // --- two umbrellas re-export the same stand-in: the siblings of the one that comes first in sAllImages win ---
      auto twoUmbrellas = [&](bool firstUmbrellaFirst, uintptr_t closeOfS1, uintptr_t closeOfS2) {
        reset(cache); sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
        ImageLoader *standIn = image("/usr/lib/system/libsystem_malloc.dylib"); standIn->exports.erase("_close");
        ImageLoader *s1 = sibling("/usr/lib/system/libsystem_info.dylib", closeOfS1), *s2 = sibling("/usr/lib/system/libsystem_c.dylib", closeOfS2);
        if (closeOfS1 == 0) s1->exports.clear();
        if (closeOfS2 == 0) s2->exports.clear();
        ImageLoader *u1 = image("/usr/lib/libSystem.B.dylib"), *u2 = image("/usr/lib/libSystem.C.dylib");
        u1->reExports = {standIn, s1}; u2->reExports = {standIn, s2};
        for (ImageLoader *i : {s1, s2}) sAllImages.push_back(i);
        if (firstUmbrellaFirst) { sAllImages.push_back(u1); sAllImages.push_back(u2); } else { sAllImages.push_back(u2); sAllImages.push_back(u1); }
        sAllImages.push_back(standIn); sDiskOverridesOfCacheImages.push_back({standIn, 1});
        overrideSplitCacheGotSlots();
      };
      twoUmbrellas(true, 0x5000, 0x7000);  CHECK(cache.lastAddress["_close"] == (0x5000 | tk));
      twoUmbrellas(false, 0x5000, 0x7000); CHECK(cache.lastAddress["_close"] == (0x7000 | tk));
      twoUmbrellas(true, 0, 0x7000);       CHECK(cache.lastAddress["_close"] == (0x7000 | tk));   // only the later umbrella's sibling defines it
      twoUmbrellas(true, 0x5000, 0);       CHECK(cache.lastAddress["_close"] == (0x5000 | tk));   // only the earlier umbrella's sibling defines it

      // --- the verdicts of a stand-in are kept across passes once libSystem is initialized: the stand-in's exports are changed between the passes to tell a
      // remembered answer from a new lookup (a real image's exports never change) ---
      auto memoCase = [&](ImageLoader *&standIn, ImageLoader *&umbrella, ImageLoader *&sib) {
        reset(cache); processInfo.libSystemInitialized = true;
        sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
        standIn = image("/usr/lib/system/libsystem_malloc.dylib");
        sib = sibling("/usr/lib/system/libsystem_c.dylib", 0x5000);
        umbrella = image("/usr/lib/libSystem.B.dylib"); umbrella->reExports = {standIn, sib};
        for (ImageLoader *i : {sib, umbrella, standIn}) sAllImages.push_back(i);
        sDiskOverridesOfCacheImages.push_back({standIn, 1});
        overrideSplitCacheGotSlots();                                  // _open, _close: the stand-in's; _nosuchsymbol: nobody's
        CHECK(cache.lastAddress["_open"] == (0x1000 | tk) && cache.failedHas("_nosuchsymbol"));
        cache.applied.clear(); cache.lastAddress.clear(); cache.failed.clear();
      };
      ImageLoader *m1, *m2, *m3;
      // a hit is remembered (with its adapted target): the second pass does not look again
      memoCase(m1, m2, m3);
      m1->exports["_open"] = 0x9999;
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress["_open"] == (0x1000 | tk) && sGotOverrideVerdicts != nullptr && sGotOverrideVerdicts->size() == 1);
      // a miss is remembered too
      memoCase(m1, m2, m3);
      m1->exports["_nosuchsymbol"] = 0x3000;
      overrideSplitCacheGotSlots();
      CHECK(cache.failedHas("_nosuchsymbol") && cache.lastAddress.count("_nosuchsymbol") == 0);
      // a sibling that comes or goes drops the verdicts of that stand-in, the hits (an earlier definer) and the misses alike
      memoCase(m1, m2, m3);
      m1->exports["_nosuchsymbol"] = 0x3000;
      ImageLoader *earlier = sibling("/usr/lib/system/libsystem_info.dylib", 0x6000); earlier->exports["_open"] = 0x7000;
      sAllImages.push_back(earlier); m2->reExports = {m1, earlier, m3};
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress["_nosuchsymbol"] == (0x3000 | tk) && !cache.failedHas("_nosuchsymbol") && cache.lastAddress["_open"] == (0x1000 | tk));
      cache.applied.clear(); cache.lastAddress.clear(); m2->reExports = {m1, m3};   // and back: still re-resolved
      m1->exports.erase("_open");
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress.count("_open") == 0 && cache.failedHas("_open"));
      // the other siblings change nothing for a stand-in they do not belong to: a second stand-in keeps its own verdicts
      memoCase(m1, m2, m3);
      ImageLoader *other = image("/usr/lib/system/libsystem_kernel.dylib"); other->exports.clear(); sAllImages.push_back(other); sDiskOverridesOfCacheImages.push_back({other, 2});
      m1->exports["_open"] = 0x9999;                                  // a changed export tells a kept verdict from a new lookup
      overrideSplitCacheGotSlots();
      CHECK(sGotOverrideVerdicts != nullptr && sGotOverrideVerdicts->size() == 2);
      CHECK(cache.lastAddress["_open"] == (0x1000 | tk) && (*sGotOverrideVerdicts)[m1].hits.size() == 2);   // m1's own verdicts survive
      // unloading an image clears every verdict
      cache.applied.clear(); cache.lastAddress.clear(); m1->exports["_open"] = 0x9999;
      removeImageVerdicts();
      CHECK(sGotOverrideVerdicts == nullptr || sGotOverrideVerdicts->empty());
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress["_open"] == (0x9999 | tk));
      // while launching (libSystem not initialized) nothing is kept: the next pass looks again
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      ImageLoader *launched = image("/usr/lib/system/libsystem_malloc.dylib"); sAllImages.push_back(launched); sDiskOverridesOfCacheImages.push_back({launched, 1});
      overrideSplitCacheGotSlots();
      CHECK(sGotOverrideVerdicts == nullptr || sGotOverrideVerdicts->empty());
      launched->exports["_open"] = 0x9999; cache.applied.clear();
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress["_open"] == (0x9999 | tk));

      // a class queried before a non-class symbol still invalidates verdicts when siblings change
      memoCase(m1, m2, m3);
      ImageLoader *newSib = sibling("/usr/lib/system/libsystem_info.dylib", 0x6000); newSib->exports["_nosuchsymbol"] = 0x8000;
      sAllImages.push_back(newSib); m2->reExports = {m1, newSib, m3};
      cache.extraFirst = true; cache.extraNames = {"_OBJC_CLASS_$_BeforeMiss"};
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress["_nosuchsymbol"] == (0x8000 | tk) && !cache.failedHas("_nosuchsymbol") && newSib->neverUnload);
      // another image supplying a class before objc registers must also be pinned neverUnload
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      ImageLoader *clsProv = image("/usr/lib/libdefiner.dylib"); clsProv->exports["_OBJC_CLASS_$_Pinned"] = 0x4200; sAllImages.push_back(clsProv);
      cache.extraNames = {"_OBJC_CLASS_$_Pinned"};
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress["_OBJC_CLASS_$_Pinned"] == 0x4200 && clsProv->neverUnload);

      // --- DARLING_DYLD_FROM_DARLING overrides the allow-list skip in overrideSplitCacheGotSlots ---
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libSystem.B.dylib", true));
      shadow("/usr/lib/libz.1.dylib", 3);
      overrideSplitCacheGotSlots();
      CHECK(cache.calls.empty());
      dyld3::darling::cacheControl() = dyld3::darling::CacheControl();
      CHECK(dyld3::darling::parseImageSelectors("/usr/lib/libz.1.dylib", &dyld3::darling::cacheControl().fromDarling) == nullptr);
      overrideSplitCacheGotSlots();
      CHECK(cache.calls.size() == 1 && cache.calls[0] == 3);
      dyld3::darling::cacheControl() = dyld3::darling::CacheControl();

      // --- the exporter's own cpu subtype decides whether the adapters wrap the target: an arm64e exporter is bound as it is ---
      reset(cache); sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      ImageLoader *signedKernel = image("/usr/lib/system/libsystem_kernel.dylib"); signedKernel->header.cpusubtype = 2;
      sAllImages.push_back(signedKernel); sDiskOverridesOfCacheImages.push_back({signedKernel, 1});
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress.size() == 2 && cache.lastAddress["_open"] == 0x1000 && cache.lastAddress["_close"] == 0x2000);
      reset(cache); sAllImages.push_back(image("/usr/lib/libz.1.dylib", true)); shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress["_open"] == (0x1000 | dyld3::darling::kThunkBit));   // the control: the same exporter as a plain image
      // a cache that is not arm64e has plain importers, so nothing is wrapped
      reset(cache); cache.arch = "arm64"; sAllImages.push_back(image("/usr/lib/libz.1.dylib", true)); shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress["_open"] == 0x1000 && cache.lastAddress["_close"] == 0x2000);
      // a symbol the recorded image re-exports belongs to the image that defines it, and its subtype is the one that counts
      reset(cache); sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      ImageLoader *definer3 = image("/usr/lib/system/libsystem_c.dylib"); definer3->header.cpusubtype = 2;
      ImageLoader *facade = image("/usr/lib/system/libsystem_kernel.dylib"); facade->reexportedFrom["_close"] = definer3;
      sAllImages.push_back(facade); sDiskOverridesOfCacheImages.push_back({facade, 1});
      overrideSplitCacheGotSlots();
      CHECK(cache.lastAddress["_open"] == (0x1000 | dyld3::darling::kThunkBit) && cache.lastAddress["_close"] == 0x2000);

      // --- the image a stand-in replaces is a plain client although no cache image of that index is loaded; a covered stand-in is not; cache-control pin skips both ---
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));                    // the only cache image loaded: index 3
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);                           // replaced, index 1 is not loaded
      shadow("/usr/lib/libz.1.dylib", 3);                                            // allow-listed: skipped, index 3 stays the loaded image's
      overrideSplitCacheGotSlots();
      { const std::vector<int> want = {DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientPatch, DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientPatch, DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientIgnore};
        CHECK(!cache.actionsOf.empty() && cache.actionsOf[0] == want); }            // the replaced 1 patches, the loaded 3 patches, every other index is untouched
      cache.actionsOf.clear(); shadow("/usr/lib/system/libsystem_c.dylib", 2);
      overrideSplitCacheGotSlots();
      { const std::vector<int> want = {DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientRunning, DyldSharedCache::kPlainClientPatch, DyldSharedCache::kPlainClientRunning, DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientIgnore};
        CHECK(!cache.actionsOf.empty() && cache.actionsOf.back() == want); }
      // an allow-listed replacement is not a client, a replaced image beside it is
      reset(cache);
      sAllImages.push_back(image("/usr/lib/system/libsystem_c.dylib", true));
      shadow("/usr/lib/libz.1.dylib", 3);
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      overrideSplitCacheGotSlots();
      { const std::vector<int> want = {DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientPatch, DyldSharedCache::kPlainClientPatch, DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientIgnore};
        CHECK(cache.calls == std::vector<uint32_t>{1} && !cache.actionsOf.empty() && cache.actionsOf[0] == want); }
      // a replaced image is a client only when its stand-in leaves some export to the cache; the check is made once per record
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      ImageLoader *covers = image("/usr/lib/system/libsystem_kernel.dylib"); covers->exports["_nosuchsymbol"] = 0x3000;   // defines everything but the objc class, which does not count
      sAllImages.push_back(covers); sDiskOverridesOfCacheImages.push_back({covers, 1});
      overrideSplitCacheGotSlots();
      { const std::vector<int> want = {DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientPatch, DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientIgnore};
        CHECK(!cache.actionsOf.empty() && cache.actionsOf[0] == want); }                // index 1 is covered: not a client
      shadow("/usr/lib/system/libsystem_c.dylib", 2);                                   // keeps _nosuchsymbol: a client
      overrideSplitCacheGotSlots();
      CHECK(cache.coverageChecks == 2);                                                 // each record asked once, however many passes
      { const std::vector<int> want = {DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientPatch, DyldSharedCache::kPlainClientRunning, DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientIgnore};
        CHECK(cache.actionsOf.back() == want); }                                        // a second pass patches only the new client
      // a missing _OBJC_CLASS_$_ export with non-kind-8 (0) is NOT nilled by resolveExportOnce, so it keeps the replaced image as a plain client
      reset(cache);
      cache.nonKind8Class = true;
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      ImageLoader *coversNon8 = image("/usr/lib/system/libsystem_kernel.dylib"); coversNon8->exports["_nosuchsymbol"] = 0x3000;
      sAllImages.push_back(coversNon8); sDiskOverridesOfCacheImages.push_back({coversNon8, 1});
      overrideSplitCacheGotSlots();
      { const std::vector<int> want = {DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientPatch, DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientPatch, DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientIgnore};
        CHECK(!cache.actionsOf.empty() && cache.actionsOf[0] == want); }
      cache.nonKind8Class = false;
      // #50 cache-control: a pinned image is skipped as a replaced plain client, while an unpinned allow-listed image (FROM_DARLING) is checked
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libSystem.B.dylib", true));
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);                              // exporter 1 stays active
      shadow("/usr/lib/system/libsystem_c.dylib", 2);                                   // pinned to cache via cacheControl
      dyld3::darling::cacheControl() = dyld3::darling::CacheControl();
      CHECK(dyld3::darling::parseImageSelectors("/usr/lib/system/libsystem_c.dylib", &dyld3::darling::cacheControl().fromCache) == nullptr);
      overrideSplitCacheGotSlots();
      CHECK(cache.calls == std::vector<uint32_t>{1} && cache.coverageChecks == 1);      // pinned index 2 skipped entirely
      { const std::vector<int> want = {DyldSharedCache::kPlainClientPatch, DyldSharedCache::kPlainClientPatch, DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientIgnore};
        CHECK(!cache.actionsOf.empty() && cache.actionsOf[0] == want); }
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libSystem.B.dylib", true));
      shadow("/usr/lib/libz.1.dylib", 3);                                               // unpinned via FROM_DARLING
      dyld3::darling::cacheControl() = dyld3::darling::CacheControl();
      CHECK(dyld3::darling::parseImageSelectors("/usr/lib/libz.1.dylib", &dyld3::darling::cacheControl().fromDarling) == nullptr);
      overrideSplitCacheGotSlots();
      CHECK(cache.calls == std::vector<uint32_t>{3} && cache.coverageChecks == 1);
      { const std::vector<int> want = {DyldSharedCache::kPlainClientPatch, DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientPatch, DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientIgnore};
        CHECK(!cache.actionsOf.empty() && cache.actionsOf[0] == want); }
      dyld3::darling::cacheControl() = dyld3::darling::CacheControl();

      // --- cached LC_REEXPORT_DYLIB children inherit the parent stand-in (transitive, cycles/diamonds, direct overrides, pins, dlopen clients) ---
      // 1-level child: both parent (1) and child (2) are patched, and both are checked in sReplacedKeepsExports
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      cache.reExports[1] = {2};
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      overrideSplitCacheGotSlots();
      CHECK((cache.calls == std::vector<uint32_t>{1, 2}));
      CHECK(cache.coverageChecks == 2);
      { const std::vector<int> want = {DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientPatch, DyldSharedCache::kPlainClientPatch, DyldSharedCache::kPlainClientPatch, DyldSharedCache::kPlainClientIgnore, DyldSharedCache::kPlainClientIgnore};
        CHECK(cache.actionsOf.size() == 2 && cache.actionsOf[0] == want && cache.actionsOf[1] == want); }
      // a dlopen bringing a new cache client patches plain locations for both parent and re-exported child
      cache.calls.clear(); cache.patchedClients.clear();
      sAllImages.push_back(image("/usr/lib/libSystem.B.dylib", true));
      overrideSplitCacheGotSlots();
      CHECK((cache.calls == std::vector<uint32_t>{1, 2}) && (cache.patchedClients == std::vector<uint64_t>{1, 1}));

      // transitive chain (1 -> 2 -> 4 -> 5)
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      cache.reExports[1] = {2}; cache.reExports[2] = {4}; cache.reExports[4] = {5};
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      overrideSplitCacheGotSlots();
      CHECK((cache.calls == std::vector<uint32_t>{1, 2, 4, 5}));

      // cycles (1 -> 1, 1 -> 2 -> 1) and diamond (1 -> 2, 4; 2 -> 5; 4 -> 5) terminate and patch each once
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      cache.reExports[1] = {1, 2, 4};
      cache.reExports[2] = {1, 5, 2};
      cache.reExports[4] = {5, 2};
      cache.reExports[5] = {1, 4};
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      overrideSplitCacheGotSlots();
      CHECK((cache.calls == std::vector<uint32_t>{1, 2, 4, 5}));

      // child (1) with its own direct disk override listed AFTER parent (0) is NOT hijacked and keeps its own subtree (2)
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      cache.reExports[0] = {1}; cache.reExports[1] = {2};
      { ImageLoader *p = image("/usr/lib/libSystem.B.dylib"); p->exports = {{"_open", 0x1100}, {"_close", 0x1200}};
        ImageLoader *c = image("/usr/lib/system/libsystem_kernel.dylib"); c->exports = {{"_open", 0x2100}, {"_close", 0x2200}};
        sAllImages.push_back(p); sAllImages.push_back(c);
        sDiskOverridesOfCacheImages.push_back({p, 0});
        sDiskOverridesOfCacheImages.push_back({c, 1});
        gLinkContext.verboseMapping = true;
        overrideSplitCacheGotSlots();
        gLinkContext.verboseMapping = false;
        CHECK((cache.calls == std::vector<uint32_t>{0, 1, 2}));
        CHECK(cache.lastAddressByIndex[0]["_open"] == (0x1100 | tk));
        CHECK(cache.lastAddressByIndex[1]["_open"] == (0x2100 | tk));
        CHECK(cache.lastAddressByIndex[2]["_open"] == (0x2100 | tk));
        unsigned parentOpenLogs = 0; bool sawChildForSubtree = false;
        for (const std::string &l : logged) {
          parentOpenLogs += (l.find("dyld: patched /usr/lib/libSystem.B.dylib _open ->") != std::string::npos);
          sawChildForSubtree |= (l.find("dyld: patched /usr/lib/system/libsystem_kernel.dylib (for /usr/lib/system/libsystem_c.dylib) _open -> /prefix/usr/lib/system/libsystem_kernel.dylib") != std::string::npos);
        }
        CHECK(parentOpenLogs == 1 && sawChildForSubtree); }

      // direct override of a pinned child (2) prevents parent (1) from hijacking or recursing through it to (5)
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libSystem.B.dylib", true));
      cache.reExports[1] = {2}; cache.reExports[2] = {5};
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      shadow("/usr/lib/system/libsystem_c.dylib", 2);
      dyld3::darling::cacheControl() = dyld3::darling::CacheControl();
      CHECK(dyld3::darling::parseImageSelectors("/usr/lib/system/libsystem_c.dylib", &dyld3::darling::cacheControl().fromCache) == nullptr);
      overrideSplitCacheGotSlots();
      CHECK(cache.calls == std::vector<uint32_t>{1});
      dyld3::darling::cacheControl() = dyld3::darling::CacheControl();

      // pinned parent (1) with unpinned child (2): neither parent nor child is patched
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libSystem.B.dylib", true));
      cache.reExports[1] = {2};
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      dyld3::darling::cacheControl() = dyld3::darling::CacheControl();
      CHECK(dyld3::darling::parseImageSelectors("/usr/lib/system/libsystem_kernel.dylib", &dyld3::darling::cacheControl().fromCache) == nullptr);
      overrideSplitCacheGotSlots();
      CHECK(cache.calls.empty());
      dyld3::darling::cacheControl() = dyld3::darling::CacheControl();

      // late direct override (B) of a child (2) already inherited by parent (P) keeps P as the stand-in (consistent GOT/plain/verdicts)
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      cache.reExports[1] = {2};
      { ImageLoader *p = image("/usr/lib/system/libsystem_kernel.dylib"); p->exports = {{"_open", 0x1100}, {"_close", 0x1200}};
        sAllImages.push_back(p); sDiskOverridesOfCacheImages.push_back({p, 1});
        overrideSplitCacheGotSlots();
        CHECK(cache.lastAddressByIndex[2]["_open"] == (0x1100 | tk));
        cache.calls.clear(); cache.lastAddressByIndex.clear();
        ImageLoader *b = image("/usr/lib/system/libsystem_c.dylib"); b->exports = {{"_open", 0x3100}, {"_close", 0x3200}};
        sAllImages.push_back(b); sDiskOverridesOfCacheImages.push_back({b, 2});
        sAllImages.push_back(image("/usr/lib/libSystem.B.dylib", true));
        gLinkContext.verboseMapping = true;
        overrideSplitCacheGotSlots();
        gLinkContext.verboseMapping = false;
        CHECK(cache.lastAddressByIndex[2]["_open"] == (0x1100 | tk));
        bool sawSkip = false;
        for (const std::string &l : logged)
          sawSkip |= l.find("keeps earlier stand-in /usr/lib/system/libsystem_kernel.dylib (late override /usr/lib/system/libsystem_c.dylib skipped)") != std::string::npos;
        CHECK(sawSkip); }

      // pinned child (allow-listed index 3, or FROM_CACHE index 2) is skipped and NOT recursed through; FROM_DARLING unpins it
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libSystem.B.dylib", true));
      cache.reExports[1] = {3}; cache.reExports[3] = {2};
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      overrideSplitCacheGotSlots();
      CHECK(cache.calls == std::vector<uint32_t>{1});
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libSystem.B.dylib", true));
      cache.reExports[1] = {3}; cache.reExports[3] = {2};
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      dyld3::darling::cacheControl() = dyld3::darling::CacheControl();
      CHECK(dyld3::darling::parseImageSelectors("/usr/lib/libz.1.dylib", &dyld3::darling::cacheControl().fromDarling) == nullptr);
      overrideSplitCacheGotSlots();
      CHECK((cache.calls == std::vector<uint32_t>{1, 3, 2}));
      dyld3::darling::cacheControl() = dyld3::darling::CacheControl();
      reset(cache);
      sAllImages.push_back(image("/usr/lib/libSystem.B.dylib", true));
      cache.reExports[1] = {2}; cache.reExports[2] = {4};
      shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
      dyld3::darling::cacheControl() = dyld3::darling::CacheControl();
      CHECK(dyld3::darling::parseImageSelectors("/usr/lib/system/libsystem_c.dylib", &dyld3::darling::cacheControl().fromCache) == nullptr);
      overrideSplitCacheGotSlots();
      CHECK(cache.calls == std::vector<uint32_t>{1});
      dyld3::darling::cacheControl() = dyld3::darling::CacheControl();

      // a re-exported child (2) that is itself loaded from the cache: its clients get what the stand-in defines, a class the stand-in lacks
      // is the child's own and never nil, and the child's pointers to its own exports are not touched
      {
        const int I = DyldSharedCache::kPlainClientIgnore, P = DyldSharedCache::kPlainClientPatch;
        for (bool registered : {false, true}) {
          reset(cache); sNotifyObjCMapped = registered ? (void *)1 : nullptr;
          cache.reExports[1] = {2};
          cache.extraNames = {"_OBJC_CLASS_$_OnlyInChild", "_OBJC_CLASS_$_InBoth", "_OBJC_CLASS_$_Nowhere"};
          ImageLoader *parent = image("/usr/lib/system/libsystem_kernel.dylib"), *child = image("/usr/lib/system/libsystem_c.dylib", true), *other = image("/usr/lib/libother.dylib");
          parent->exports["_OBJC_CLASS_$_InBoth"] = 0x5000;
          child->exports = {{"_open", 0x7000}, {"_nosuchsymbol", 0x7100}, {"_OBJC_CLASS_$_OnlyInChild", 0x7200}, {"_OBJC_CLASS_$_InBoth", 0x7300}};
          other->exports["_OBJC_CLASS_$_OnlyInChild"] = 0x9000;
          sAllImages = {parent, child, other}; sDiskOverridesOfCacheImages.push_back({parent, 1});
          overrideSplitCacheGotSlots();
          CHECK((cache.calls == std::vector<uint32_t>{1, 2}));
          std::map<std::string, uint64_t> &got = cache.lastAddressByIndex[2];
          CHECK(got["_OBJC_CLASS_$_OnlyInChild"] == 0x7200 && got["_OBJC_CLASS_$_InBoth"] == 0x5000);
          CHECK(got["_open"] == (0x1000 | dyld3::darling::kThunkBit) && !got.count("_nosuchsymbol"));   // functions are the stand-in's; one it lacks keeps the cache's pointer
          CHECK(cache.failedHas("_OBJC_CLASS_$_Nowhere"));
          CHECK((cache.actionsOf == std::vector<std::vector<int>>{{I, P, P, I, I, I}, {I, P, I, I, I, I}}));
          // the next pass has nothing to do, and one with a new client leaves the child's own pointers alone too
          cache.calls.clear(); cache.actionNull.clear(); overrideSplitCacheGotSlots();
          CHECK((cache.actionNull == std::vector<bool>{true, true}));
          cache.calls.clear(); cache.actionsOf.clear();
          sAllImages.push_back(image("/usr/lib/libz.1.dylib", true)); overrideSplitCacheGotSlots();
          CHECK((cache.calls == std::vector<uint32_t>{1, 2}));
          CHECK(cache.actionsOf.size() == 2 && cache.actionsOf[1][2] == I && cache.actionsOf[1][3] == P);
        }

        // a dlopen loads the child after a pass that redirected its pointers: they get its own exports back, once, and a new client gets
        // the child's class instead of the nil that the first pass recorded
        reset(cache);
        cache.reExports[1] = {2}; cache.extraNames = {"_OBJC_CLASS_$_OnlyInChild"};
        sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
        shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
        overrideSplitCacheGotSlots();
        CHECK(cache.actionsOf.size() == 2 && cache.actionsOf[1][2] == P);                     // absent: the exports it keeps run with Darling's classes
        CHECK(cache.failedHas("_OBJC_CLASS_$_OnlyInChild"));
        ImageLoader *late = image("/usr/lib/system/libsystem_c.dylib", true);
        late->exports = {{"_open", 0x7000}, {"_close", 0x7050}, {"_nosuchsymbol", 0x7100}, {"_OBJC_CLASS_$_OnlyInChild", 0x7200}};
        sAllImages.push_back(late); sNotifyObjCMapped = (void *)1;
        cache.calls.clear(); cache.actionsOf.clear(); cache.failed.clear();
        overrideSplitCacheGotSlots();
        CHECK((cache.calls == std::vector<uint32_t>{1, 2, 2}));
        CHECK((cache.actionsOf.back() == std::vector<int>{I, I, P, I, I, I}));
        CHECK((cache.failed == std::vector<std::string>{"_nosuchsymbol", "_OBJC_CLASS_$_OnlyInChild"}));   // exporter 1 lacks both; the child's own pointers all resolve
        CHECK(cache.actionsOf[0][2] == P && cache.actionsOf[1][2] == I);                      // it has not run: its pointers to other exporters are patched
        CHECK(cache.lastAddressByIndex[2]["_open"] == 0x7000 && cache.lastAddressByIndex[2]["_nosuchsymbol"] == 0x7100 && cache.lastAddressByIndex[2]["_OBJC_CLASS_$_OnlyInChild"] == 0x7200);
        cache.calls.clear(); cache.failed.clear(); cache.lastAddressByIndex.clear();
        sAllImages.push_back(image("/usr/lib/libSystem.B.dylib", true));
        overrideSplitCacheGotSlots();
        CHECK((cache.calls == std::vector<uint32_t>{1, 2}) && cache.lastAddressByIndex[2]["_OBJC_CLASS_$_OnlyInChild"] == 0x7200);
        CHECK(late->resolverLookups == 0);                                                    // the cache's own pointer to an export with a resolver is its stub

        // two children that a pass handled as replaced, loaded by one dlopen with a new stand-in (5): each is a new client of the other and of 5
        reset(cache);
        cache.reExports[1] = {2, 4};
        sAllImages.push_back(image("/usr/lib/libSystem.B.dylib", true));
        shadow("/usr/lib/system/libsystem_kernel.dylib", 1);
        overrideSplitCacheGotSlots();
        sAllImages.push_back(image("/usr/lib/system/libsystem_c.dylib", true)); sAllImages.push_back(image("/usr/lib/system/libsystem_malloc.dylib", true));
        shadow("/usr/lib/system/libsystem_platform.dylib", 5);
        cache.calls.clear(); cache.actionsOf.clear();
        overrideSplitCacheGotSlots();
        CHECK((cache.calls == std::vector<uint32_t>{1, 2, 2, 4, 4, 5}));
        for (size_t c : {0, 3, 5}) CHECK(cache.actionsOf[c][2] == P);
        for (size_t c : {0, 1, 5}) CHECK(cache.actionsOf[c][4] == P);
        cache.calls.clear(); cache.actionNull.clear(); overrideSplitCacheGotSlots();
        CHECK((cache.calls == std::vector<uint32_t>{1, 2, 4, 5}) && (cache.actionNull == std::vector<bool>{true, true, true, true}));
      }

      // separate sSplitCacheClassVerdicts per exporter index and memoized sGotOverrideVerdicts reused by inherited child
      reset(cache);
      processInfo.libSystemInitialized = true;
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      cache.reExports[1] = {2};
      cache.extraNames = {"_OBJC_CLASS_$_FromParent"};
      { ImageLoader *p = image("/usr/lib/system/libsystem_kernel.dylib"); p->exports = {{"_open", 0x1000}, {"_close", 0x2000}};
        sAllImages.push_back(p); sDiskOverridesOfCacheImages.push_back({p, 1});
        overrideSplitCacheGotSlots();
        CHECK(sSplitCacheClassVerdicts != nullptr && sSplitCacheClassVerdicts->count(1) == 1 && sSplitCacheClassVerdicts->count(2) == 1);
        CHECK(sGotOverrideVerdicts != nullptr && sGotOverrideVerdicts->size() == 1 && (*sGotOverrideVerdicts)[p].hits["_open"] == (0x1000 | tk));
        // mutate p's export after pass 1 and add a new client: child (2) must reuse the memoized verdict from p
        p->exports["_open"] = 0x9999;
        cache.lastAddressByIndex.clear();
        sAllImages.push_back(image("/usr/lib/libSystem.B.dylib", true));
        overrideSplitCacheGotSlots();
        CHECK(cache.lastAddressByIndex[2]["_open"] == (0x1000 | tk)); }

      // --- a reader error halts, naming the exporter and the reason ---
      reset(cache);
      cache.error = "patch info is damaged";
      sAllImages.push_back(image("/usr/lib/libz.1.dylib", true));
      shadow("/usr/lib/system/libsystem_c.dylib", 2);
      bool threw = false;
      try { overrideSplitCacheGotSlots(); } catch (const std::runtime_error &e) { threw = true; CHECK(strstr(e.what(), "libsystem_c.dylib") && strstr(e.what(), "patch info is damaged")); }
      CHECK(threw);
      printf(failures ? "RESULT failed (%d)\\n" : "RESULT ok\\n", failures);
      return failures != 0;
    }
  CPP
  out, st = Open3.capture2e('clang++', '-std=c++17', '-fblocks', '-Wno-everything', "#{dir}/test.cpp", '-o', "#{dir}/test")
  abort out unless st.success?
  out, st = Open3.capture2e("#{dir}/test")
  puts out
  abort 'patch info v4 wiring test failed' unless st.success? && out.include?('RESULT ok')
  puts 'PASS patch info override wiring in dyld2.cpp'
end
