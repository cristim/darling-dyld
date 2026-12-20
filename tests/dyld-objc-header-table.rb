# The lookup behind _dyld_is_preoptimized_objc_image_loaded: finding the cache libobjc's objc header table from its objc_opt_ro
# (versions 15 and 16 only) and resolving an imageID to the mach header its entry names. The cache content is untrusted, so
# every read must stay inside the cache range and end on a mach header. This test cuts the block between the "begin objc header
# table" and "end objc header table" markers out of src/dyldAPIsInLibSystem.cpp, builds it natively and runs it over a SYNTHETIC
# cache held in memory (no guest, no Darling build): a well-formed table, an index past count, entsize below and above the
# bounds, an offset outside the cache or onto a non-header, a bad magic, versions 15, 16 and rejected ones. Mutants of the
# block must each fail the driver.
# usage: ruby tests/dyld-objc-header-table.rb [checkout]
require 'tmpdir'
require 'open3'

ROOT = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
$failures = 0
def check(desc, ok, detail = nil)
  if ok
    puts "PASS #{desc}"
  else
    $failures += 1
    puts "FAIL #{desc}#{detail ? ": #{detail}" : ''}"
  end
end

WRAPPERS = File.read("#{ROOT}/src/dyldAPIsInLibSystem.cpp")
from = WRAPPERS.index("// begin objc header table\n") or abort 'begin marker not found'
to = WRAPPERS.index("// end objc header table\n", from) or abort 'end marker not found'
BLOCK = WRAPPERS[from...to].freeze
check 'the block is defined once', WRAPPERS.scan("// begin objc header table\n").size == 1

DRIVER = <<~'CPP'
  #include <stdio.h>
  #define EXPECT(cond) do { if ( !(cond) ) { printf("FAIL line %d: %s\n", __LINE__, #cond); ++failures; } } while (0)
  static int failures;

  // the synthetic cache: opt at 0x100, table at 0x200, mach headers at 0x800 + 0x40 * i
  alignas(16) static uint8_t cache[0x2000];
  static const size_t CACHE_LEN = sizeof(cache);
  static const uint32_t MAGIC = 0xfeedfacfu;
  static uint32_t decoy = 0xfeedfacfu;   // a valid magic outside the cache
  static uint8_t* const OPT = cache + 0x100;
  static ObjCHeaderOptRO* const TABLE = (ObjCHeaderOptRO*)(cache + 0x200);
  static uint8_t* header(unsigned i) { return cache + 0x800 + 0x40 * i; }

  static void build(uint32_t version, uint32_t count, uint32_t entsize)
  {
    memset(cache, 0, sizeof(cache));
    memcpy(OPT, &version, 4);
    int32_t off = (int32_t)((uint8_t*)TABLE - OPT);
    memcpy(OPT + 12, &off, 4);
    TABLE->count = count;
    TABLE->entsize = entsize;
    for ( unsigned i = 0; i < 10; ++i ) {
      memcpy(header(i), &MAGIC, 4);
      uint8_t* entry = TABLE->entries + (uint64_t)i * entsize;
      if ( entry + sizeof(intptr_t) > cache + CACHE_LEN ) break;
      intptr_t o = (intptr_t)(header(i) - entry);
      memcpy(entry, &o, sizeof(o));
    }
  }
  static void setOffset(unsigned i, intptr_t o) { memcpy(TABLE->entries + (uint64_t)i * TABLE->entsize, &o, sizeof(o)); }
  static const void* look(unsigned i) { return objcHeaderTableMachHeader(TABLE, (uint16_t)i, cache, CACHE_LEN); }

  int main()
  {
    build(16, 8, 16);
    EXPECT(objcHeaderTableFromOpt(OPT) == TABLE);
    EXPECT(look(0) == header(0));
    EXPECT(look(5) == header(5));
    EXPECT(look(7) == header(7));
    EXPECT(look(8) == nullptr);        // index == count
    EXPECT(look(0xffff) == nullptr);   // past count
    EXPECT(objcHeaderTableMachHeader(TABLE, 0, nullptr, 0) == nullptr);   // no cache range
    EXPECT(objcHeaderTableMachHeader(TABLE, 0, cache + 0x208, 0x1000) == nullptr);   // count and entsize outside the range, entry 0 inside
    EXPECT(objcHeaderTableMachHeader(TABLE, 0, cache, 0x204) == nullptr);   // table header cut by the range

    // versions
    build(15, 8, 16);
    EXPECT(objcHeaderTableFromOpt(OPT) == TABLE);
    EXPECT(look(1) == header(1));
    for ( uint32_t v : { 0u, 14u, 17u, 0xffffffffu } ) {
      build(v, 8, 16);
      EXPECT(objcHeaderTableFromOpt(OPT) == nullptr);
    }
    build(16, 8, 16);
    int32_t zero = 0;
    memcpy(OPT + 12, &zero, 4);
    EXPECT(objcHeaderTableFromOpt(OPT) == nullptr);   // no table
    EXPECT(objcHeaderTableFromOpt(nullptr) == nullptr);

    // entsize: below the two-pointer entry, at the 64 bound, above it
    build(16, 8, 8);
    EXPECT(look(0) == nullptr);
    EXPECT(look(1) == nullptr);
    build(16, 8, 15);
    EXPECT(look(0) == nullptr);
    build(16, 8, 24);                  // a larger entry of a newer cache still resolves
    EXPECT(look(3) == header(3));
    build(16, 8, 64);
    EXPECT(look(2) == header(2));
    build(16, 8, 65);
    EXPECT(look(0) == nullptr);
    build(16, 8, 0xffffffffu);
    EXPECT(look(0) == nullptr);
    build(16, 0xffff, 64);             // entry far past the cache
    EXPECT(look(0xfffe) == nullptr);

    // untrusted offsets and headers
    build(16, 8, 16);
    setOffset(2, (intptr_t)((uint8_t*)&decoy - (TABLE->entries + 2 * 16)));   // a header outside the cache
    EXPECT(look(2) == nullptr);
    EXPECT(look(3) == header(3));
    setOffset(2, (intptr_t)(cache + CACHE_LEN - 2 - (TABLE->entries + 2 * 16)));   // header cut by the range end
    EXPECT(look(2) == nullptr);
    setOffset(2, (intptr_t)1 << 62);
    EXPECT(look(2) == nullptr);
    setOffset(2, -((intptr_t)1 << 62));
    EXPECT(look(2) == nullptr);
    setOffset(2, (intptr_t)(header(2) + 4 - (TABLE->entries + 2 * 16)));       // inside the cache, not a header
    EXPECT(look(2) == nullptr);
    uint32_t bad = 0xfeedface;         // the 32-bit magic is not a 64-bit header
    memcpy(header(4), &bad, 4);
    EXPECT(look(4) == nullptr);
    memset(header(4), 0, 4);
    EXPECT(look(4) == nullptr);

    if ( failures == 0 )
      printf("ok\n");
    return failures != 0;
  }
CPP

def build_run(dir, block)
  File.write("#{dir}/run.cpp", "#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n#include <stdlib.h>\n#include <initializer_list>\n#{block}\n#{DRIVER}")
  out, status = Open3.capture2e('clang++', '-std=c++17', '-Wall', '-Wno-unused-function', "#{dir}/run.cpp", '-o', "#{dir}/run")
  return [false, "build failed:\n#{out}"] unless status.success?
  out, status = Open3.capture2e("#{dir}/run")
  [status.success? && out.include?('ok'), out]
end

Dir.mktmpdir('dyld-objc-header-table-') do |dir|
  ok, out = build_run(dir, BLOCK)
  check 'the lookup resolves a well-formed table and rejects every malformed one', ok, out

  # probes: each mutant must make the driver fail
  mutants = {
    'an index past count is accepted' => ['(imageID >= images->count) || ', ''],
    'the entsize lower bound is dropped' => ['(entsize < 2 * sizeof(intptr_t)) || ', ''],
    'the entsize upper bound is dropped' => [' || (entsize > 64)', ''],
    'the entry is not range checked' => ['!objcRangeHolds(entry, entsize, cacheBase, cacheLen)', 'false'],
    'the header address is not range checked' => ['!objcRangeHolds((const void*)header, sizeof(uint32_t), cacheBase, cacheLen)', 'false'],
    'the table is not range checked' => ['!objcRangeHolds(images, sizeof(ObjCHeaderOptRO), cacheBase, cacheLen)', 'false'],
    'the magic is not checked' => ['0xfeedfacfu : 0xfeedfaceu', 'magic : magic'],
    'version 16 is rejected' => ['(version != 15) && (version != 16)', '(version != 15)'],
    'version 15 is rejected' => ['(version != 15) && (version != 16)', '(version != 16)'],
    'any version is accepted' => ['((version != 15) && (version != 16)) || ', ''],
    'the table offset is read at byte 8' => ['opt + 12', 'opt + 8'],
  }
  mutants.each do |name, (text, with)|
    abort "probe text not found: #{name}" unless BLOCK.scan(text).size == 1
    ok, out = build_run(dir, BLOCK.sub(text) { with })
    abort "probe does not compile: #{name}\n#{out}" if out.start_with?('build failed')
    check "probe killed: #{name}", !ok
  end
end

abort 'tests failed' if $failures != 0
puts 'ALL PASS'
