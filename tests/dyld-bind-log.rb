# DARLING_DYLD_LOG_BINDS: host check of dyld3/DarlingBindLog.cpp, plus probes that edit a scratch copy and must fail it.
# usage: ruby tests/dyld-bind-log.rb [checkout]
require 'tmpdir'
require 'open3'
require 'fileutils'

root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
PROBES = [
  ['no deduplication', "\t\tif ( strcmp(sKeys[i], line) == 0 ) {", "\t\tif ( false ) {"],
  ['writes while disabled', "if ( (sPath == nullptr) ||", "if ("],
  ['no newline', "line[a + b + c + 2] = '\\n';", "line[a + b + c + 2] = ' ';"],
  ['binder column dropped', "memcpy(line + a + b + 2, binder, c);", "memcpy(line + a + b + 2, provider, c < b ? c : b);"],
].freeze

def run(root, dir, name, text)
  w = File.join(dir, name); FileUtils.mkdir_p(w)
  File.write("#{w}/DarlingBindLog.cpp", text)
  exe = "#{w}/host"
  out, st = Open3.capture2e('clang++', '-std=gnu++17', '-Wall', '-I', "#{root}/dyld3", "#{root}/tests/dyld-bind-log-host.cpp", "#{w}/DarlingBindLog.cpp", '-o', exe)
  return [false, out] unless st.success?
  out, st = Open3.capture2e('timeout', '60', exe, "#{w}/list.tsv")
  [st.success? && out.include?('RESULT ok'), out]
end

src = File.read("#{root}/dyld3/DarlingBindLog.cpp")
bad = false
Dir.mktmpdir('bind-log-') do |d|
  ok, out = run(root, d, 'base', src)
  puts out.lines.grep(/^(CHECK|FAIL|RESULT)/).join
  bad = true unless ok
  PROBES.each_with_index do |(what, from, to), i|
    abort "probe #{what}: pattern not found" unless src.include?(from)
    ok, _ = run(root, d, "p#{i}", src.sub(from) { to })
    puts "PROBE #{ok ? 'NOT CAUGHT' : 'caught'}: #{what}"
    bad = true if ok
  end
end
exit(bad ? 1 : 0)
