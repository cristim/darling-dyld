# The four dyld4 data SPIs the shared cache's libobjc imports (__dyld_for_objc_header_opt_ro/rw,
# __dyld_objc_class_count, __dyld_lookup_section_info): their rows in dyldAPIs.cpp's lookup table, their
# declarations and definitions. The section lookup itself is main's _dyld_lookup_section_info, replayed against
# hand-built mach headers by tests/dyld-section-info.rb.
# Usage: ruby tests/dyld-objc-data-apis.rb [checkout]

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

APIS = File.read("#{ROOT}/src/dyldAPIs.cpp")
WRAPPERS = File.read("#{ROOT}/src/dyldAPIsInLibSystem.cpp")
DYLDPRIV = File.read("#{ROOT}/gen/usr/local/include/mach-o/dyld_priv.h")
D3APIS = File.read("#{ROOT}/dyld3/APIs.cpp")
D3HDR = File.read("#{ROOT}/dyld3/APIs.h")

# --- the lookup table ---------------------------------------------------------------------------
table = APIS[/static const struct dyld_func dyld_funcs\[\] = \{(.*?)\n\};/m, 1]
abort 'dyld_funcs table not found' unless table
rows = table.scan(/^\s*\{"([^"]+)",\s*\(void\*\)([A-Za-z0-9_:]+)\s*\},?\s*$/)
            .to_h
SIGNATURES = {
  '__dyld_for_objc_header_opt_ro' => 'const void* _dyld_for_objc_header_opt_ro(void)',
  '__dyld_for_objc_header_opt_rw' => 'void* _dyld_for_objc_header_opt_rw(void)',
  '__dyld_objc_class_count'       => 'uint32_t _dyld_objc_class_count(void)',
  '__dyld_lookup_section_info'    => 'struct _dyld_section_info_result _dyld_lookup_section_info(',
}
SIGNATURES.each do |name, sig|
  impl = sig[/_dyld_[a-z0-9_]+\(/]&.delete_suffix('(') or abort "no implementation name in #{sig}"
  check("table row #{name} -> #{impl}", rows[name] == impl, rows[name].inspect)
end
check('unknown name is not in the table', !rows.key?('__dyld_no_such_api'))
check('lookup reports an unknown name as absent',
      APIS.match?(/int _dyld_func_lookup\(const char\* name, void\*\* address\)\n\{\n\tfor \(.*?\) \{\n.*?\*address = 0;\n\treturn false;/m))

# --- declarations and the section-kind enum -----------------------------------------------------
SIGNATURES.each do |_name, sig|
  check("dyld_priv.h declares #{sig}", DYLDPRIV.match?(/^extern #{Regexp.escape(sig)}/m))
end
check('dyld_priv.h declares _dyld_lookup_section_info with the result struct',
      DYLDPRIV.match?(/^extern struct _dyld_section_info_result _dyld_lookup_section_info\(const struct mach_header\* mh,\n\s+_dyld_section_location_info_t locationHandle,\n\s+enum _dyld_section_location_kind kind\);/))
check('result struct carries buffer then bufferSize',
      DYLDPRIV.match?(/struct _dyld_section_info_result \{\n\s+void\*   buffer;\n\s+size_t  bufferSize;\n\};/))
KINDS = %w[
  _dyld_section_location_text_swift5_protos _dyld_section_location_text_swift5_proto
  _dyld_section_location_text_swift5_types _dyld_section_location_text_swift5_replace
  _dyld_section_location_text_swift5_replace2 _dyld_section_location_text_swift5_ac_funcs
  _dyld_section_location_objc_image_info _dyld_section_location_data_sel_refs
  _dyld_section_location_data_msg_refs _dyld_section_location_data_class_refs
  _dyld_section_location_data_super_refs _dyld_section_location_data_protocol_refs
  _dyld_section_location_data_class_list _dyld_section_location_data_non_lazy_class_list
  _dyld_section_location_data_stub_list _dyld_section_location_data_category_list
  _dyld_section_location_data_category_list2 _dyld_section_location_data_non_lazy_category_list
  _dyld_section_location_data_protocol_list _dyld_section_location_data_objc_fork_ok
  _dyld_section_location_data_raw_isa
].freeze
enum_body = DYLDPRIV[/enum _dyld_section_location_kind \{(.*?)\n\};/m, 1]
abort 'section kind enum not found' unless enum_body
declared = enum_body.scan(/_dyld_section_location_[a-z0-9_]+/).reject { |k| k == '_dyld_section_location_count' }
check('section kinds are in dyld order', declared == KINDS, declared.inspect)
check('_dyld_section_location_count follows the kinds', enum_body.match?(/_dyld_section_location_data_raw_isa,\s*\n\s*\/\/[^\n]*\n\s*_dyld_section_location_count,/))
SIGNATURES.each do |_name, sig|
  check("libsystem defines #{sig}", WRAPPERS.match?(/^#{Regexp.escape(sig)}/m))
end
check('libsystem defines _dyld_lookup_section_info with its three parameters',
      WRAPPERS.match?(/^struct _dyld_section_info_result _dyld_lookup_section_info\(const struct mach_header\* mh,\n\s+_dyld_section_location_info_t locationHandle,\n\s+enum _dyld_section_location_kind kind\)\n\{/))
check('dyld3/APIs.h declares the dyld3 branch',
      SIGNATURES.values.all? { |sig| D3HDR.match?(/\b#{Regexp.escape(sig[/\b_dyld_[a-z0-9_]+\(/])}/) })

# Both images define these, and neither links the other's translation unit: libdyld builds dyld3/APIs.cpp
# and the dyld executable builds src/dyldAPIs.cpp, so each needs the definitions and the shared helper.
check('dyld3/APIs.cpp includes the shared section helper', D3APIS.match?(/^#include "ObjCSectionInfo\.h"/))
check('dyld3/APIs.cpp defines the lookup', D3APIS.match?(/^struct _dyld_section_info_result _dyld_lookup_section_info\(/m))
check('dyldAPIs.cpp includes the shared section helper', APIS.match?(/^#include "ObjCSectionInfo\.h"/))
SIGNATURES.each do |_name, sig|
  check("dyldAPIs.cpp defines #{sig}", APIS.match?(/^#{Regexp.escape(sig)}/m))
end

abort 'tests failed' if $failures != 0
