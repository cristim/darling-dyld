# Builds tests/cache-closure-scan.cpp and runs it on synthetic split caches (tests/gen-closure-scan-fixture.py).
#
# The hazard fixture holds one pointer from image A into a chain page of image B, which is outside A's dependency closure,
# and must be reported (exit 1, ESCAPE-HAZARD=1, the pair named); the control is the same cache with that slot pointing at
# A itself and must scan clean (exit 0). Both pin the whole classification: self, closure (including images reached only
# through a weak, a re-export and an upward edge), a target page without a chain, a page shared with an image of the
# closure, a high8 byte in a plain slot, one authenticated slot, a page owned by no image, and a chain page that overlaps
# an excluded (__OBJC_RO) segment.
# Malformed caches must be refused with exit status 2 and a message (a wrapping load command size, a too-small segment
# command, an unterminated image path, a sub-cache with the wrong uuid or a path in its suffix, overlapping segments); a
# chain that leaves its page is a chain error, exit status 1. Synthetic data only.
#
# With DYLD_REAL_CACHE_DIR set it then scans that real cache as well and prints the summary (counts and install names
# only; it reads the files with mmap, read-only, and needs well under 1 GB resident). The real-cache result is
# informational: hazards there are expected (libobjc, libswiftPrespecialized), so it never fails this test.
#
# Usage: ruby tests/cache-closure-scan.rb [checkout]
require 'tmpdir'
require 'open3'
root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))

def run(*cmd)
  out, status = Open3.capture2e(*cmd)
  [out, status]
end

failures = []
check = lambda do |ok, what|
  puts "#{ok ? 'ok  ' : 'FAIL'} #{what}"
  failures << what unless ok
end

Dir.mktmpdir('cache-closure-scan-') do |dir|
  tool = "#{dir}/cache-closure-scan"
  out, st = run('g++', '-std=c++17', '-O1', '-Wall', '-Wextra', '-Werror', '-I', "#{root}/dyld3/shared-cache",
                '-I', "#{root}/tests", "#{root}/tests/cache-closure-scan.cpp", '-o', tool)
  abort "build failed:\n#{out}" unless st.success?
  gen = lambda do |name, *flags|
    fx = "#{dir}/#{name}"
    out, st = run('python3', '-I', "#{root}/tests/gen-closure-scan-fixture.py", fx, *flags)
    abort "fixture generation failed:\n#{out}" unless st.success?
    fx
  end

  { 'hazard' => ['--hazard'], 'control' => [] }.each do |name, flag|
    out, st = run(tool, gen.(name, *flag))
    hazard = name == 'hazard'
    check.(st.exitstatus == (hazard ? 1 : 0), "#{name}: exit status #{st.exitstatus}")
    check.(out.include?('images=8 '), "#{name}: eight images")
    check.(out.include?('dependencies: total=4 unresolved-by-install-name=0'), "#{name}: four dependencies, all resolved")
    check.(out.include?('chain pages=7: owned-by-no-image=1 owned-by-one-image=5 owned-by-several-images=1 overlapping-an-excluded-segment=3'),
           "#{name}: page ownership (one global page, five single-owner pages, one shared by C and D, three beside an __OBJC_RO or __LINKEDIT segment)")
    check.(out.include?('slots=18 (auth=1) chain-errors=0 targets-outside-the-mappings=0'), "#{name}: eighteen slots, one authenticated, no chain error")
    check.(out.include?('slots in pages owned by no image (the global pass) =2, of which pointing into some image\'s chain page=1'),
           "#{name}: the global page's two slots")
    classes = "closure=3 outside-every-image=0 (into a chain page: 0) escape-benign=3 escape-page-shared-with-closure=1 ESCAPE-HAZARD=#{hazard ? 1 : 0}"
    check.(out.include?("self=#{hazard ? 8 : 9} #{classes}"), "#{name}: slot classes")
    if hazard
      check.(out.include?('hazard 1 slots: /usr/lib/libA.dylib -> /usr/lib/libB.dylib'), "#{name}: the hazard pair is named")
      check.(out.include?('hazard source images=1') && out.include?('source 1 slots -> 1 distinct pages of 1 images: /usr/lib/libA.dylib'),
             "#{name}: one source image, one target page")
      check.(out.include?('section 1 slots: __DATA,__data -> __DATA,__objc_const'), "#{name}: the hazard's sections are named")
    else
      check.(out.include?('hazard pairs=0'), "#{name}: no hazard pair")
    end
  end

  out, st = run(tool, "#{dir}/control", '--image', '/usr/lib/libA.dylib', '--image', '/usr/lib/libNone.dylib')
  check.(out.include?('image /usr/lib/libA.dylib: own chain pages=1, global pages=1, closure images=5 closure chain pages=5 (+1 global)'),
         '--image: the closure of A is A, C, E, F, G and owns five chain pages')
  check.(out.include?('image /usr/lib/libNone.dylib: not in the cache'), '--image: an unknown image is reported')

  %w[chain-leaves-page misaligned-chain].each do |brk|
    out, st = run(tool, gen.(brk, '--break', brk))
    check.(st.exitstatus == 1 && out.include?('chain-errors=1'), "#{brk}: a chain error, exit status #{st.exitstatus}")
  end

  {
    'cmdsize-wrap' => 'load command overruns',
    'short-seg-cmd' => 'segment command is too small',
    'path-unterminated' => 'image path is not terminated',
    'bad-uuid' => 'sub-cache uuid does not match',
    'suffix-slash' => 'sub-cache file suffix is invalid',
    'segment-overlap' => 'segments of the images overlap',
    'dylib-name-unterminated' => 'dylib name not terminated',
    'bad-magic' => 'no 64-bit Mach-O header',
    'mapping-wrap' => 'mapping address range wraps',
    'mapping-outside-file' => 'mapping outside its file',
  }.each do |brk, message|
    out, st = run(tool, gen.(brk, '--break', brk))
    check.(st.exitstatus == 2 && out.include?(message), "#{brk}: refused with exit status 2 (#{st.exitstatus}), #{message}")
  end
  out, st = run(tool, "#{dir}/does-not-exist")
  check.(st.exitstatus == 2, "missing cache directory: exit status #{st.exitstatus}")

  real = ENV['DYLD_REAL_CACHE_DIR']
  if real && File.file?("#{real}/dyld_shared_cache_arm64e")
    out, st = run(tool, real, '--image', '/usr/lib/libz.1.dylib', '--hazards', '5')
    puts "real cache (exit #{st.exitstatus}, informational):", out
  else
    puts 'SKIP real cache: set DYLD_REAL_CACHE_DIR to scan it'
  end
end

if failures.empty?
  puts 'PASS cache-closure-scan'
else
  puts "FAILED: #{failures.size}"
  exit 1
end
