# The answer layer of include/swift-conformance-tables.h (mode on answers, shadow and off never; type then metadata fall-through;
# the loaded predicate decides) on a synthetic cache, plus mutants that must fail, and a check that dyldAPIs.cpp and libdyld
# forward the two lookups. No real cache, no dyld build: the glue in dyldAPIs.cpp is proven by the guest runs (T5), where the per-table a= counter shows what was answered.
# Usage: ruby tests/swift-conformance-api.rb [checkout]
require 'tmpdir'
require 'open3'
require 'fileutils'
root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
api = File.read("#{root}/src/dyldAPIs.cpp")
lib = File.read("#{root}/src/dyldAPIsInLibSystem.cpp")
api.include?('snprintf(') and abort 'dyldAPIs.cpp calls snprintf: dyld::log only (e40f2215b)'
api.include?('return swift_conformance::Verdict::Valid') and abort 'dyldAPIs.cpp answers Valid itself: the verdict comes from validate()'
abort 'shadowCheck must return Verdict' unless api =~ /static swift_conformance::Verdict shadowCheck\(/
['swift_conformance::FirstLoaded first;', '{"__dyld_find_protocol_conformance",', '{"__dyld_find_foreign_type_protocol_conformance",', 'swift_conformance::answerProtocol(dyld::gSwiftTablesMode,',
 'swift_conformance::answerForeign(dyld::gSwiftTablesMode,', 'swift_conformance::shadowReportDue(lookups)', 'return shadowCheck(state, hit, protocol, nullptr);', '(answered not_found)', 'return shadowCheck(state, hit, protocolDescriptor, (hit.via == swift_conformance::Via::Type) ? typeDescriptor : metadataType);', 'return shadowCheck(state, hit, protocol, nullptr);', 'return verdict;', 'table[(int)via].answered, 1, __ATOMIC_RELAXED)', 'table[(int)swift_conformance::Via::Foreign].answered, 1, __ATOMIC_RELAXED)', 'logShadowCounters("first validated hit in a table")', 'logShadowCounters("exit")', 'if ( const objc_opt::objc_opt_t* opt = cache->objcOpt() )',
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
    'protocol answers in shadow mode' => ["const Hit hit = lookupProtocol(t, protocol, metadata, typeDescriptor, inMapped, isLoaded);\n\tconst bool accepted = (onHit(hit) == Verdict::Valid);\n\treturn (mode == kSwiftTablesOn && accepted)", "const Hit hit = lookupProtocol(t, protocol, metadata, typeDescriptor, inMapped, isLoaded);\n\tconst bool accepted = (onHit(hit) == Verdict::Valid);\n\treturn (mode != kSwiftTablesOff && accepted)"],
    'foreign answers in shadow mode' => ["Via::Foreign };\n\tconst bool accepted = (onHit(hit) == Verdict::Valid);\n\treturn (mode == kSwiftTablesOn && accepted)", "Via::Foreign };\n\tconst bool accepted = (onHit(hit) == Verdict::Valid);\n\treturn (mode != kSwiftTablesOff && accepted)"],
    'mode on answers a rejected protocol hit' => ["const Hit hit = lookupProtocol(t, protocol, metadata, typeDescriptor, inMapped, isLoaded);\n\tconst bool accepted = (onHit(hit) == Verdict::Valid);\n\treturn (mode == kSwiftTablesOn && accepted)", "const Hit hit = lookupProtocol(t, protocol, metadata, typeDescriptor, inMapped, isLoaded);\n\tconst bool accepted = (onHit(hit) == Verdict::Valid);\n\treturn (mode == kSwiftTablesOn)"],
    'mode on answers a rejected foreign hit' => ["Via::Foreign };\n\tconst bool accepted = (onHit(hit) == Verdict::Valid);\n\treturn (mode == kSwiftTablesOn && accepted)", "Via::Foreign };\n\tconst bool accepted = (onHit(hit) == Verdict::Valid);\n\treturn (mode == kSwiftTablesOn)"],
    'mode on answers without asking the validator (protocol)' => ["const Hit hit = lookupProtocol(t, protocol, metadata, typeDescriptor, inMapped, isLoaded);\n\tconst bool accepted = (onHit(hit) == Verdict::Valid);", "const Hit hit = lookupProtocol(t, protocol, metadata, typeDescriptor, inMapped, isLoaded);\n\tconst bool accepted = true;"],
    'shadow protocol hits are not reported' => ["const Hit hit = lookupProtocol(t, protocol, metadata, typeDescriptor, inMapped, isLoaded);\n\tconst bool accepted = (onHit(hit) == Verdict::Valid);", "const Hit hit = lookupProtocol(t, protocol, metadata, typeDescriptor, inMapped, isLoaded);\n\tconst bool accepted = (mode == kSwiftTablesOn) && (onHit(hit) == Verdict::Valid);"],
    'mode on answers an unverified protocol hit' => ["const Hit hit = lookupProtocol(t, protocol, metadata, typeDescriptor, inMapped, isLoaded);\n\tconst bool accepted = (onHit(hit) == Verdict::Valid);", "const Hit hit = lookupProtocol(t, protocol, metadata, typeDescriptor, inMapped, isLoaded);\n\tconst bool accepted = (onHit(hit) != Verdict::Mismatch);"],
    'mode on answers an unverified foreign hit' => ["Via::Foreign };\n\tconst bool accepted = (onHit(hit) == Verdict::Valid);", "Via::Foreign };\n\tconst bool accepted = (onHit(hit) != Verdict::Mismatch);"],
    'off mode probes the tables' => ["\tif ( mode == kSwiftTablesOff )\n\t\treturn nullptr;\n\tconst Hit hit = lookupProtocol", "\tconst Hit hit = lookupProtocol"],
    'the metadata table accepts any kind' => [': (kind == detail::kIndirectObjCClass);', ': true;'],
    'the kind mask is two bits' => ['(d->flags >> 3) & 7;', '(d->flags >> 3) & 3;'],
    'a name that does not resolve is valid' => ['return classMatches(name, typeOrMetadata) ? Verdict::Valid : Verdict::Mismatch;', 'return Verdict::Valid;'],
    'a foreign hit of any kind passes' => ['return descriptorKind ? Verdict::Unverified : Verdict::Mismatch;', 'return Verdict::Unverified;'],
    'the first class of a name is not required to be loaded' => ['if ( isLoaded && object == nullptr )', 'if ( object == nullptr )'],
    'the enumeration continues past the first loaded class' => ['return object != nullptr;', 'return false;'],
    'the name end byte is not checked' => [' || !inMapped(name + length, 1)', ''],
    'the metadata fall-through' => ["\tif ( hit.conformance == nullptr )\n\t\thit = { findMetadata(t, protocol, metadata, inMapped, isLoaded), Via::Metadata };\n", ''],
    'the type table is skipped' => ['Hit hit = { findType(t, protocol, typeDescriptor, inMapped, isLoaded), Via::Type };', 'Hit hit = { nullptr, Via::Type };'],
    'the validator compares the wrong protocol' => ['resolved != (uint64_t)(uintptr_t)protocol )', 'resolved != (uint64_t)(uintptr_t)typeOrMetadata )'],
    'the validator reads the build-time cell' => ['out = (uint64_t)strip(*(const uint64_t*)target);', 'out = (uint64_t)(uintptr_t)target;'],
    'the validator skips the signature strip' => ['out = (uint64_t)strip(*(const uint64_t*)target);', 'out = *(const uint64_t*)target;'],
    'the validator skips the loaded-image check' => [' || !inLoadedCacheImage(hit.conformance)', ''],
    'a reference of the wrong kind is accepted' => ["\tif ( !wantsKind )\n\t\treturn Verdict::Mismatch;\n", ''],
    'the report skips the powers of two' => ['(lookups & (lookups - 1)) == 0 || ', ''],
    'the report skips every 4096th lookup' => [' || (lookups % 4096) == 0', ''],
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
end
puts 'ALL PASS'
