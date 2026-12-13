# The answer layer of include/swift-conformance-tables.h (mode on answers, shadow and off never; type then metadata fall-through;
# the loaded predicate decides) on a synthetic cache, plus mutants that must fail, and a check that dyldAPIs.cpp and libdyld
# forward the two lookups. No real cache, no dyld build: the glue in dyldAPIs.cpp is proven by the guest runs (T4, T5).
# Usage: ruby tests/swift-conformance-api.rb [checkout]
require 'tmpdir'
require 'open3'
require 'fileutils'
root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
api = File.read("#{root}/src/dyldAPIs.cpp")
lib = File.read("#{root}/src/dyldAPIsInLibSystem.cpp")
['{"__dyld_find_protocol_conformance",', '{"__dyld_find_foreign_type_protocol_conformance",', 'swift_conformance::answerProtocol(dyld::gSwiftTablesMode,',
 'swift_conformance::answerForeign(dyld::gSwiftTablesMode,', 'if ( const objc_opt::objc_opt_t* opt = cache->objcOpt() )',
 'const DyldSharedCache* cache = objcRuntimeCache();', 'cache->header.mappingOffset > offsetof(dyld_cache_header, swiftOptsSize)'].each do |text|
  api.include?(text) or abort "dyldAPIs.cpp lacks: #{text}"
end
['dyld_func_lookup_and_resign("__dyld_find_protocol_conformance", &p)', 'dyld_func_lookup_and_resign("__dyld_find_foreign_type_protocol_conformance", &p)'].each do |text|
  lib.include?(text) or abort "dyldAPIsInLibSystem.cpp lacks: #{text}"
end

def build(root, header_dir, out, *extra)
  o, st = Open3.capture2e('clang++', '-std=c++17', '-O1', '-Wall', '-Wno-unused-function', '-Wno-c99-extensions', *extra,
                          "-I#{header_dir}", "-I#{root}/include", "#{root}/tests/swift-conformance-api.cpp", '-o', out)
  abort "build failed:\n#{o}" unless st.success?
end

Dir.mktmpdir('swift-conformance-api-') do |dir|
  FileUtils.mkdir_p("#{dir}/orig")
  FileUtils.cp("#{root}/include/swift-conformance-tables.h", "#{dir}/orig/")
  build(root, "#{dir}/orig", "#{dir}/good", '-fsanitize=address')
  out, st = Open3.capture2e("#{dir}/good")
  puts out
  abort 'swift conformance api test failed' unless st.success?
  header = File.read("#{root}/include/swift-conformance-tables.h")
  mutants = {
    'protocol answers in shadow mode' => ["found = findMetadata(t, protocol, metadata, inMapped, isLoaded);\n\treturn (mode == kSwiftTablesOn) ? found : nullptr;", "found = findMetadata(t, protocol, metadata, inMapped, isLoaded);\n\treturn found;"],
    'the metadata fall-through' => ["\tif ( found == nullptr )\n\t\tfound = findMetadata(t, protocol, metadata, inMapped, isLoaded);\n", ''],
    'the type table is skipped' => ['const void* found = findType(t, protocol, typeDescriptor, inMapped, isLoaded);', 'const void* found = nullptr;'],
  }
  mutants.each do |name, (from, to)|
    abort "mutant text not found: #{name}" unless header.scan(from).size == 1
    FileUtils.mkdir_p("#{dir}/m")
    File.write("#{dir}/m/swift-conformance-tables.h", header.sub(from) { to })
    build(root, "#{dir}/m", "#{dir}/mutant", '-fsanitize=address')
    _, st = Open3.capture2e("#{dir}/mutant")
    puts "#{st.success? ? 'SURVIVED' : 'killed'}: #{name}"
    abort "mutant survived: #{name}" if st.success?
  end
  # the foreign mode gate is a separate line of the header
  from = "\tconst void* found = findForeign(t, protocol, name, nameLength, inMapped, isLoaded);\n\treturn (mode == kSwiftTablesOn) ? found : nullptr;"
  abort 'foreign mutant text not found' unless header.scan(from).size == 1
  File.write("#{dir}/m/swift-conformance-tables.h", header.sub(from) { "\treturn findForeign(t, protocol, name, nameLength, inMapped, isLoaded);" })
  build(root, "#{dir}/m", "#{dir}/mutant", '-fsanitize=address')
  _, st = Open3.capture2e("#{dir}/mutant")
  puts "#{st.success? ? 'SURVIVED' : 'killed'}: foreign answers in shadow mode"
  abort 'mutant survived: foreign answers in shadow mode' if st.success?
end
puts 'ALL PASS'
