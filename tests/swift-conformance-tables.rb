# Host test of include/swift-conformance-tables.h: round trip of every 1000th entry of the type, metadata and foreign tables of the
# real macOS 26 split cache (read-only), misses, duplicate runs, objc loaded predicate, a probe benchmark, then mutants that must fail.
# Local only: skipped (exit 0, "SKIP") when the cache directory is absent. Cache directory: DYLD_SHARED_CACHE_SPLIT_DIR, else
# ~/mnt/macos-cryptex-os/root/System/Library/dyld.
# Usage: ruby tests/swift-conformance-tables.rb [checkout]
require 'tmpdir'
require 'open3'
require 'fileutils'
root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
cache = ENV['DYLD_SHARED_CACHE_SPLIT_DIR'] || File.expand_path('~/mnt/macos-cryptex-os/root/System/Library/dyld')
cache = '' unless File.exist?("#{cache}/dyld_shared_cache_arm64e")
def build(root, header_dir, dir, name, *extra)
  out, st = Open3.capture2e('clang++', '-std=c++17', '-O2', *extra, '-Wall', '-Wno-unused-function', '-Wno-unused-variable', '-Wno-c99-extensions',
                            "-I#{header_dir}", "-I#{root}/include", "-I#{root}/dyld3/shared-cache", "#{root}/tests/swift-conformance-tables.cpp", '-o', "#{dir}/#{name}")
  abort "build failed:\n#{out}" unless st.success?
end
Dir.mktmpdir('swift-conformance-tables-') do |dir|
  FileUtils.mkdir_p("#{dir}/orig")
  FileUtils.cp("#{root}/include/swift-conformance-tables.h", "#{dir}/orig/")
  build(root, "#{dir}/orig", dir, 'good')
  out, st = Open3.capture2e("#{dir}/good", cache)
  puts out
  if st.exitstatus == 77
    puts 'SKIP: no cache directory (set DYLD_SHARED_CACHE_SPLIT_DIR); synthetic cases passed'
    exit 0
  end
  abort 'swift conformance tables test failed' unless st.success?
  build(root, "#{dir}/orig", dir, 'asan', '-fsanitize=address')
  out, st = Open3.capture2e("#{dir}/asan", cache)
  abort "the AddressSanitizer build failed:\n#{out}" unless st.success?
  puts 'ASan build: ok'

  header = File.read("#{root}/include/swift-conformance-tables.h")
  mutants = {
    'checkbyte shift' => ['((firstKeyByte & 0x7) << 5)', '((firstKeyByte & 0x7) << 4)'],
    'the shift == 64 branch' => ['(t->shift == 64) ? 0 : (val >> t->shift)', '(val >> t->shift)'],
    'the conformance region check' => ['return inMapped(conformance, 1) ? conformance : nullptr;', 'return conformance;'],
    'the duplicate run bound' => ['next + sizeof(Location) > ref.end || ', ''],
    'the entry protocol comparison' => ['return e.key1 == type && e.key2 == proto;', 'return e.key1 == type;'],
    'the entry type comparison' => ['return e.key1 == type && e.key2 == proto;', 'return e.key2 == proto;'],
    'the slot bound' => ["\tif ( h >= t->capacity )\n\t\treturn false;\n", ''],
    'the mask bound' => ['(uint64_t)t->mask >= t->roundedTabSize || ', ''],
    'the table arrays region check' => ['|| !inMapped(t, extent)', ''],
    'the extent without the targets array' => ['(uint64_t)t->capacity * (1 + sizeof(uint32_t))', '(uint64_t)t->capacity'],
    'the foreign name length comparison' => ['entryNameLength == nameLength && ', ''],
    'the foreign protocol comparison' => ['return e.key2 == proto && entryNameLength', 'return entryNameLength'],
    'the table header region check' => ["\tif ( !inMapped(t, sizeof(HashTable)) )\n\t\treturn false;\n", ''],
    'the entry table-end bound' => ['at + sizeof(Location) > ref.end || ', ''],
    'the entry region check' => [' || !inMapped(at, sizeof(Location))', ''],
    'the foreign name region check' => [' && inMapped(entryName, nameLength)', ''],
    'the foreign name comparison' => [' && memcmp(entryName, name, nameLength) == 0', ''],
    'the Swift header region check' => [' || !inMapped(base + swiftOptsOffset, sizeof(OptimizationHeader))', ''],
    'the protocol low-bit mask' => ['(int64_t)(lowBitMeansCell ? (value & ~1) : value)', '(int64_t)value'],
    'the version check' => ['if ( h->version != OptimizationHeader::supportedVersion )', 'if ( false )'],
  }
  mutants.each do |name, (from, to)|
    abort "mutant text not found: #{name}" unless header.scan(from).size == 1
    FileUtils.mkdir_p("#{dir}/#{name.hash}")
    File.write("#{dir}/#{name.hash}/swift-conformance-tables.h", header.sub(from) { to })
    build(root, "#{dir}/#{name.hash}", dir, 'mutant', '-fsanitize=address')
    out, st = Open3.capture2e("#{dir}/mutant", cache)
    puts "#{st.success? ? 'SURVIVED' : 'killed'}: #{name}"
    abort "mutant survived: #{name}" if st.success?
  end
end
puts 'ALL PASS'
