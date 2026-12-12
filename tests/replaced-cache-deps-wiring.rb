# Wiring of loadReplacedCacheDependencies() in src/dyld2.cpp: a disk image that stands in for a cache image gets the cache
# image's direct dependencies loaded as cache images (CoreServicesInternal for CoreFoundation), once per record, only with a cache
# image in the process, and from link() before the GOT override. A source check: the behaviour needs a real macOS cache and is
# covered by the guest run of the xcode rmin setup (no isRealized abort, and the dependency is loaded from the cache).
# Usage: ruby tests/replaced-cache-deps-wiring.rb [checkout]
root = File.realpath(ARGV.fetch(0, File.expand_path('..', __dir__)))
dyld2 = File.read("#{root}/src/dyld2.cpp")
dyld2_h = File.read("#{root}/src/dyld2.h")
fn = dyld2[/^static void loadReplacedCacheDependencies\(\)\n\{.*?^\}/m] or abort 'loadReplacedCacheDependencies missing'
link_fn = dyld2[/^void link\(ImageLoader\* image, bool forceLazysBound.*?^\}/m] or abort 'link missing'
record = dyld2_h[/^\tstruct DiskOverrideOfCacheImage \{.*?^\t\};/m] or abort 'DiskOverrideOfCacheImage missing'
checks = {
  'the record has the once-flag' => record.include?('bool				dependenciesLoaded'),
  'records are created unflagged' => dyld2.include?('{ image, found.cacheImageIndex, false }'),
  'gated on a split cache' => fn.include?('!cache->isSplitCache()'),
  'gated on a cache image in the process' => fn =~ /inSharedCache\(\);\s*if \( !cacheImageLoaded \)\s*return;/,
  'flag set before loading (link() re-enters)' => fn.index('dependenciesLoaded = true') < fn.index('load(dependency'),
  'a copy of the record is used, the vector can grow' => fn.include?('const DiskOverrideOfCacheImage record = '),
  'dependencies come from the cache image own load commands' => fn.include?('forEachDependentDylib') && fn.include?('findInSharedCacheImage'),
  'only direct dependencies, no recursion into them' => fn.scan('forEachDependentDylib').size == 1,
  'an already linked dependency is skipped' => fn.include?('if ( loaded->isLinked() )'),
  'the dependency is linked as a root' => fn.include?('link(loaded, false, true,'),
  'a failed load is logged, not silent' => fn =~ /catch \(const char\* msg\)\s*\{\s*dyld::log\("dyld: could not load/,
  'link() calls it after the image is linked and before the override' =>
    link_fn.index('image->link(gLinkContext') < link_fn.index('loadReplacedCacheDependencies();') &&
    link_fn.index('loadReplacedCacheDependencies();') < link_fn.index('overrideSplitCacheGotSlots();'),
  'only under DARLING' => dyld2[/^#ifdef DARLING\n\/\/ A disk image that stands in.*?^static void loadReplacedCacheDependencies/m] ? true : false,
}
bad = checks.reject { |_, ok| ok }
bad.each_key { |k| puts "FAIL #{k}" }
abort "#{bad.size} failed" unless bad.empty?
puts "ok   #{checks.size} wiring checks"
