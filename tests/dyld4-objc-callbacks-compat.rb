# Host test for dyld4 _dyld_objc_notify_register (v0) and _dyld_objc_register_callbacks (v2, v3, v4)
# compatibility under DARLING. Extracts the real function bodies from dyld4/libdyld/libdyldGlue.cpp,
# dyld4/dyld/DyldAPIs.cpp, and dyld4/dyld/DyldRuntimeState.cpp and compiles them on the host both with
# -DDARLING=1 and without -DDARLING.
# Usage: ruby tests/dyld4-objc-callbacks-compat.rb [checkout]
require 'tmpdir'
require 'open3'

ROOT = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
GLUE = File.read("#{ROOT}/dyld4/libdyld/libdyldGlue.cpp")
APIS = File.read("#{ROOT}/dyld4/dyld/DyldAPIs.cpp")
STATE = File.read("#{ROOT}/dyld4/dyld/DyldRuntimeState.cpp")
HDR = File.read("#{ROOT}/dyld4/dyld/DyldRuntimeState.h")

def extract_fn(src, sig_re)
  m = src.match(sig_re)
  abort "missing function matching #{sig_re}" unless m
  i = src.index('{', m.end(0) - 1)
  depth = 0
  j = i
  while j < src.length
    c = src[j]
    depth += 1 if c == '{'
    if c == '}'
      depth -= 1
      return src[m.begin(0)..j] if depth == 0
    end
    j += 1
  end
  abort "unbalanced braces for #{sig_re}"
end

glue_fn = extract_fn(GLUE, /^void _dyld_objc_register_callbacks\(const _dyld_objc_callbacks\* callbacks\)\s*\n\{/m)
notify_fn = extract_fn(APIS, /^void APIs::_dyld_objc_notify_register\(ReadOnlyCallback<_dyld_objc_notify_mapped> mapped,[\s\S]*?\)\s*\n\{/m)
reg_fn = extract_fn(APIS, /^void APIs::_dyld_objc_register_callbacks\(const ObjCCallbacks\* callbacks\)\s*\n\{/m)
set_fn = extract_fn(STATE, /^void RuntimeState::setObjCNotifiers\(ObjCUnmapped unmapped,[\s\S]*?\)\s*\n\{/m)
init_fn = extract_fn(STATE, /^void RuntimeState::notifyObjCInit\(const Loader\* ldr\)\s*\n\{/m)
m_map = STATE.match(/if \( \(_notifyObjCMapped3 != nullptr\)/)
abort 'missing notifyObjCMapped dispatch block' unless m_map
i = STATE.index('{', m_map.end(0))
depth = 0; j = i
while j < STATE.length
  depth += 1 if STATE[j] == '{'
  if STATE[j] == '}'
    depth -= 1
    break if depth == 0
  end
  j += 1
end
mapped_block = STATE[m_map.begin(0)..j]
abort 'missing ObjCCallbacksV2 in DyldRuntimeState.h' unless HDR.include?('struct ObjCCallbacksV2 : ObjCCallbacks')
abort 'p[31] OOB read still present' if reg_fn.include?('p[31]')

harness = <<~CPP
  #include <cassert>
  #include <cstddef>
  #include <cstdint>
  #include <cstdio>
  #include <cstring>
  #include <functional>
  #include <stdexcept>
  #include <string>
  #include <utility>
  #include <vector>

  #define BUILDING_DYLD 1
  struct mach_header { uint32_t magic; };
  using MachOLoaded = mach_header;
  typedef void* _dyld_section_location_info_t;
  struct _dyld_objc_notify_mapped_info {
      const struct mach_header* mh;
      const char* path;
      _dyld_section_location_info_t sectionLocationMetadata;
      uint32_t dyldObjCRefsOptimized : 1, flags : 31;
  };
  typedef void (*_dyld_objc_notify_mapped)(unsigned count, const char* const paths[], const struct mach_header* const mh[]);
  typedef void (*_dyld_objc_notify_init)(const char* path, const struct mach_header* mh);
  typedef void (*_dyld_objc_notify_unmapped)(const char* path, const struct mach_header* mh);
  typedef void (*_dyld_objc_notify_patch_class)(const struct mach_header*, void*, const struct mach_header*, const void*);
  typedef void (*_dyld_objc_notify_mapped2)(unsigned count, const struct _dyld_objc_notify_mapped_info infos[]);
  typedef void (*_dyld_objc_notify_init2)(const struct _dyld_objc_notify_mapped_info* info);
  typedef std::function<void(uint32_t objcImageIndex)> _dyld_objc_mark_image_mutable;
  typedef void (*_dyld_objc_notify_mapped3)(unsigned count, const struct _dyld_objc_notify_mapped_info infos[], _dyld_objc_mark_image_mutable callback);

  struct _dyld_objc_callbacks { uintptr_t version; };
  struct _dyld_objc_callbacks_v2 { uintptr_t version; _dyld_objc_notify_mapped2 mapped; _dyld_objc_notify_init2 init; _dyld_objc_notify_unmapped unmapped; _dyld_objc_notify_patch_class patches; };
  struct _dyld_objc_callbacks_v3 { uintptr_t version; _dyld_objc_notify_mapped3 mapped; _dyld_objc_notify_init2 init; _dyld_objc_notify_unmapped unmapped; _dyld_objc_notify_patch_class patches; };
  struct _dyld_objc_callbacks_v4 { uintptr_t version; _dyld_objc_notify_mapped3 mapped; _dyld_objc_notify_init2 init; _dyld_objc_notify_unmapped unmapped; _dyld_objc_notify_patch_class patches; };

  template<typename T>
  struct ReadOnlyCallback {
      T cb = nullptr;
      ReadOnlyCallback() = default;
      ReadOnlyCallback(std::nullptr_t) : cb(nullptr) {}
      ReadOnlyCallback(T fn) : cb(fn) {}
      template<typename... Args> void operator()(Args&&... a) const { cb(std::forward<Args>(a)...); }
      bool operator!=(std::nullptr_t) const { return cb != nullptr; }
  };

  namespace dyld4 {
  using ObjCMapped = ReadOnlyCallback<_dyld_objc_notify_mapped>;
  using ObjCMapped2 = ReadOnlyCallback<_dyld_objc_notify_mapped2>;
  using ObjCMapped3 = ReadOnlyCallback<_dyld_objc_notify_mapped3>;
  using ObjCInit = ReadOnlyCallback<_dyld_objc_notify_init>;
  using ObjCInit2 = ReadOnlyCallback<_dyld_objc_notify_init2>;
  using ObjCUnmapped = ReadOnlyCallback<_dyld_objc_notify_unmapped>;
  using ObjCPatchClass = ReadOnlyCallback<_dyld_objc_notify_patch_class>;

  struct ObjCCallbacks { uintptr_t version; };
  struct ObjCCallbacksV4 : ObjCCallbacks { ObjCMapped3 mapped = nullptr; ObjCInit2 init = nullptr; ObjCUnmapped unmapped = nullptr; ObjCPatchClass patches = nullptr; };
  #if defined(DARLING)
  struct ObjCCallbacksV2 : ObjCCallbacks { ObjCMapped2 mapped = nullptr; ObjCInit2 init = nullptr; ObjCUnmapped unmapped = nullptr; ObjCPatchClass patches = nullptr; };
  #endif

  struct Halted : std::runtime_error { using std::runtime_error::runtime_error; };
  [[noreturn]] void halt(const char* msg) { throw Halted(msg); }

  struct MemoryManager {
      template<typename F> static void withWritableMemory(F&& f) { f(); }
      template<typename F> static void withReadOnlyMemory(F&& f) { f(); }
  };
  struct DyldCacheDataConstLazyScopedWriter {
      DyldCacheDataConstLazyScopedWriter(struct RuntimeState&) {}
      void makeWriteable() {}
  };
  struct Locks { template<typename F> void withLoadersReadLock(F&& f) { f(); } };
  struct Config { struct { bool apis = true; bool notifications = false; } log; };
  struct Loader {
      const char* p;
      const mach_header* m;
      bool hasObjC = true;
      bool hasReadOnlyObjC = true;
      bool mayHavePlusLoad = true;
      bool dylibInDyldCache = true;
      mutable int rwCount = 0;
      mutable int roCount = 0;
      const char* path(struct RuntimeState&) const { return p; }
      const mach_header* loadAddress(struct RuntimeState&) const { return m; }
      bool dyldDoesObjCFixups() const { return false; }
      bool hasConstantSegmentsToProtect() const { return true; }
      void makeSegmentsReadWrite(struct RuntimeState&) const { ++rwCount; }
      void makeSegmentsReadOnly(struct RuntimeState&) const { ++roCount; }
  };
  struct ObjCClassReplacement { const mach_header* cacheMH; uintptr_t cacheImpl; const mach_header* rootMH; uintptr_t rootImpl; };
  #define STACK_ALLOC_ARRAY(type, name, cap) (void)(cap); struct { std::vector<type> v; void push_back(type x){ v.push_back(std::move(x)); } bool empty() const { return v.empty(); } size_t count() const { return v.size(); } type& operator[](size_t i){ return v[i]; } typename std::vector<type>::const_reference operator[](size_t i) const { return v[i]; } } name
  namespace dyld3 { struct ScopedTimer { ScopedTimer(int, uint64_t, uint64_t, uint64_t) {} }; }
  static constexpr int DBG_DYLD_TIMING_OBJC_MAP = 0, DBG_DYLD_TIMING_OBJC_INIT = 0;

  struct RuntimeState {
      Locks locks;
      Config config;
      std::vector<Loader*> loaded;
      std::vector<ObjCClassReplacement> objcReplacementClasses;
      ObjCMapped3 _notifyObjCMapped3 = nullptr;
      ObjCMapped2 _notifyObjCMapped2 = nullptr;
      ObjCMapped _notifyObjCMapped = nullptr;
      ObjCPatchClass _notifyObjCPatchClass = nullptr;
      ObjCInit2 _notifyObjCInit2 = nullptr;
      ObjCInit _notifyObjCInit = nullptr;
      ObjCUnmapped _notifyObjCUnmapped = nullptr;
      void setDyldPatchedObjCClasses() const {}
      template<typename... A> void log(const char*, A&&...) const {}
      void setObjCNotifiers(ObjCUnmapped, ObjCPatchClass, ObjCInit2, ObjCMapped3, ObjCMapped2 = nullptr, ObjCMapped = nullptr, ObjCInit = nullptr);
      void notifyObjCInit(const Loader*);
      void runNotifyMapped(const std::vector<Loader*>& newLoaders) {
          size_t count = newLoaders.size();
          uint32_t loadersWithObjC = 0;
          bool sharedCacheLoaders = false;
          std::vector<const char*> pathsBuffer(count ? count : 1);
          std::vector<const mach_header*> mhBuffer(count ? count : 1);
          std::vector<_dyld_objc_notify_mapped_info> infos(count ? count : 1);
          #{mapped_block.gsub('^(uint32_t objcImageIndex)', '[&](uint32_t objcImageIndex)').gsub('^{', '[&]{')}
      }
  };
  #{set_fn.gsub('^(uint32_t objcImageIndex)', '[&](uint32_t objcImageIndex)').gsub('^{', '[&]{')}
  #{init_fn}

  struct APIs : RuntimeState {
      void _dyld_objc_notify_register(ReadOnlyCallback<_dyld_objc_notify_mapped>, ReadOnlyCallback<_dyld_objc_notify_init>, ReadOnlyCallback<_dyld_objc_notify_unmapped>);
      void _dyld_objc_register_callbacks(const ObjCCallbacks*);
  };
  #{notify_fn}
  #{reg_fn}
  } // namespace dyld4

  static dyld4::APIs* gAPIs = nullptr;
  static void checkTPROState() {}
  #{glue_fn}

  static int g_m0 = 0, g_i0 = 0, g_m2 = 0, g_i2 = 0, g_m3 = 0, g_u = 0, g_p = 0, g_mut = 0;
  static mach_header g_mh = { 0xfeedfacf };
  static const char* g_last_path = nullptr;
  static const mach_header* g_last_mh = nullptr;
  static _dyld_section_location_info_t g_last_meta = nullptr;

  static void cb_m0(unsigned c, const char* const p[], const mach_header* const m[]) {
      g_m0 += c; g_last_path = p[0]; g_last_mh = m[0];
  }
  static void cb_i0(const char* p, const mach_header* m) { g_i0++; g_last_path = p; g_last_mh = m; }
  static void cb_m2(unsigned c, const _dyld_objc_notify_mapped_info infos[]) {
      g_m2 += c; g_last_path = infos[0].path; g_last_mh = infos[0].mh; g_last_meta = infos[0].sectionLocationMetadata;
  }
  static void cb_i2(const _dyld_objc_notify_mapped_info* info) {
      g_i2++; g_last_path = info->path; g_last_mh = info->mh; g_last_meta = info->sectionLocationMetadata;
  }
  static void cb_m3(unsigned c, const _dyld_objc_notify_mapped_info infos[], _dyld_objc_mark_image_mutable makeMut) {
      g_m3 += c; g_last_path = infos[0].path; g_last_mh = infos[0].mh; g_last_meta = infos[0].sectionLocationMetadata;
      if (makeMut) { makeMut(0); ++g_mut; }
  }
  static void cb_u(const char*, const mach_header*) { g_u++; }
  static void cb_patch(const mach_header*, void*, const mach_header*, const void*) { g_p++; }

  static bool throws_halt(auto&& f) {
      try { f(); return false; } catch (const dyld4::Halted&) { return true; }
  }

  int main() {
      dyld4::APIs apis;
      gAPIs = &apis;
      dyld4::Loader ldr { "/usr/lib/libA.dylib", &g_mh };
      apis.loaded.push_back(&ldr);
      std::vector<dyld4::Loader*> more { &ldr };

  #if defined(DARLING)
      static_assert(sizeof(dyld4::ObjCCallbacksV2) == sizeof(_dyld_objc_callbacks_v2));
      dyld4::ObjCCallbacksV2 lay{};
      const char* base_ptr = reinterpret_cast<const char*>(&lay);
      assert(static_cast<size_t>(reinterpret_cast<const char*>(&lay.mapped) - base_ptr) == offsetof(_dyld_objc_callbacks_v2, mapped));
      assert(static_cast<size_t>(reinterpret_cast<const char*>(&lay.init) - base_ptr) == offsetof(_dyld_objc_callbacks_v2, init));
      assert(static_cast<size_t>(reinterpret_cast<const char*>(&lay.unmapped) - base_ptr) == offsetof(_dyld_objc_callbacks_v2, unmapped));
      assert(static_cast<size_t>(reinterpret_cast<const char*>(&lay.patches) - base_ptr) == offsetof(_dyld_objc_callbacks_v2, patches));

      // v2 register + patches + unmapped + immediate loaded notify + subsequent mapped + init
      apis.objcReplacementClasses.push_back({ &g_mh, 1, &g_mh, 2 });
      _dyld_objc_callbacks_v2 v2 { 2, cb_m2, cb_i2, cb_u, cb_patch };
      _dyld_objc_register_callbacks((const _dyld_objc_callbacks*)&v2);
      assert(g_m2 == 1 && g_m0 == 0 && g_m3 == 0 && g_p == 1);
      assert(ldr.rwCount == ldr.roCount && ldr.rwCount == 1);
      assert(std::string(g_last_path) == "/usr/lib/libA.dylib" && g_last_mh == &g_mh && g_last_meta == &ldr);
      apis.runNotifyMapped(more);
      assert(g_m2 == 2 && ldr.rwCount == ldr.roCount && ldr.rwCount == 2);
      apis.notifyObjCInit(&ldr);
      assert(g_i2 == 1 && g_i0 == 0);
      apis._notifyObjCUnmapped("/usr/lib/libA.dylib", &g_mh);
      assert(g_u == 1);

      // v0 re-registers and clears v2 (incl. patches)
      apis._dyld_objc_notify_register(cb_m0, cb_i0, cb_u);
      assert(g_m0 == 1 && g_m2 == 2 && g_m3 == 0 && !(apis._notifyObjCPatchClass != nullptr));
      assert(ldr.rwCount == ldr.roCount && ldr.rwCount == 3);
      assert(std::string(g_last_path) == "/usr/lib/libA.dylib" && g_last_mh == &g_mh);
      apis.runNotifyMapped(more);
      assert(g_m0 == 2 && g_m2 == 2 && ldr.rwCount == ldr.roCount && ldr.rwCount == 4);
      apis.notifyObjCInit(&ldr);
      assert(g_i0 == 1 && g_i2 == 1);

      // v2 after v0 clears v0
      _dyld_objc_callbacks_v2 v2b { 2, cb_m2, nullptr, cb_u, nullptr };
      _dyld_objc_register_callbacks((const _dyld_objc_callbacks*)&v2b);
      assert(g_m2 == 3 && g_m0 == 2 && ldr.rwCount == ldr.roCount);
      apis.notifyObjCInit(&ldr);
      assert(g_i0 == 1 && g_i2 == 1);

      // v3 routes to mapped3, exercises makeImageMutable, and clears v2
      _dyld_objc_callbacks_v3 v3 { 3, cb_m3, cb_i2, cb_u, nullptr };
      _dyld_objc_register_callbacks((const _dyld_objc_callbacks*)&v3);
      assert(g_m3 == 1 && g_mut == 1 && g_m0 == 2 && g_m2 == 3 && ldr.rwCount == ldr.roCount);
      apis.runNotifyMapped(more);
      assert(g_m3 == 2 && g_mut == 2 && g_m0 == 2 && g_m2 == 3 && ldr.rwCount == ldr.roCount);
      apis.notifyObjCInit(&ldr);
      assert(g_i2 == 2 && g_i0 == 1);

      // v4 routes to mapped3
      _dyld_objc_callbacks_v4 v4 { 4, cb_m3, cb_i2, cb_u, nullptr };
      _dyld_objc_register_callbacks((const _dyld_objc_callbacks*)&v4);
      assert(g_m3 == 3 && g_mut == 3 && ldr.rwCount == ldr.roCount);

      // null mapped2 does not crash and keeps rw/ro balanced
      int rw_before = ldr.rwCount, ro_before = ldr.roCount;
      _dyld_objc_callbacks_v2 v2n { 2, nullptr, nullptr, nullptr, nullptr };
      _dyld_objc_register_callbacks((const _dyld_objc_callbacks*)&v2n);
      assert(ldr.rwCount == rw_before && ldr.roCount == ro_before);
      apis.runNotifyMapped(more);
      assert(ldr.rwCount == rw_before && ldr.roCount == ro_before);
      apis.notifyObjCInit(&ldr);
  #else
      // non-DARLING still rejects v0, v2, v3 (and logs without OOB read)
      assert(throws_halt([&]{ apis._dyld_objc_notify_register(cb_m0, cb_i0, cb_u); }));
      _dyld_objc_callbacks_v2 v2 { 2, cb_m2, cb_i2, cb_u, nullptr };
      assert(throws_halt([&]{ _dyld_objc_register_callbacks((const _dyld_objc_callbacks*)&v2); }));
      _dyld_objc_callbacks_v3 v3 { 3, cb_m3, cb_i2, cb_u, nullptr };
      assert(throws_halt([&]{ _dyld_objc_register_callbacks((const _dyld_objc_callbacks*)&v3); }));
      apis.objcReplacementClasses.push_back({ &g_mh, 1, &g_mh, 2 });
      _dyld_objc_callbacks_v4 v4 { 4, cb_m3, cb_i2, cb_u, cb_patch };
      _dyld_objc_register_callbacks((const _dyld_objc_callbacks*)&v4);
      assert(g_m3 == 1 && g_mut == 1 && g_m0 == 0 && g_i0 == 0 && g_m2 == 0 && g_i2 == 0 && g_p == 1 && g_u == 0);
      assert(ldr.rwCount == ldr.roCount && ldr.rwCount == 1);
      assert(std::string(g_last_path) == "/usr/lib/libA.dylib" && g_last_mh == &g_mh && g_last_meta == &ldr);
  #endif
      // v1 and unknown always halt
      _dyld_objc_callbacks v1 { 1 };
      assert(throws_halt([&]{ _dyld_objc_register_callbacks(&v1); }));
      _dyld_objc_callbacks v99 { 99 };
      assert(throws_halt([&]{ _dyld_objc_register_callbacks(&v99); }));
      std::puts("OK");
      return 0;
  }
CPP

Dir.mktmpdir do |dir|
  src = File.join(dir, 'test.cpp')
  File.write(src, harness)
  [['darling', ['-DDARLING=1']], ['upstream', []]].each do |label, extra|
    bin = File.join(dir, "test-#{label}")
    cmd = ['clang++', '-std=c++20', '-Wall', '-Wextra', '-Werror', *extra, src, '-o', bin]
    out, err, st = Open3.capture3(*cmd)
    abort "compile #{label} failed:\n#{out}#{err}" unless st.success?
    out, err, st = Open3.capture3(bin)
    abort "run #{label} failed (#{st.exitstatus}):\n#{out}#{err}" unless st.success? && out.strip == 'OK'
    puts "PASS #{label}"
  end
end
