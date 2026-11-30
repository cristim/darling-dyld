# Closure-containment scan of a split dyld cache

`tests/cache-closure-scan.cpp` (with the reader in `tests/split-cache-reader.h`) reads a split arm64e cache (slide info
v5) read-only and answers one question for a "slide on instantiate" policy: when an image's data pages are rebased, do
all pointers in them stay inside the image, its dependency closure (LOAD, WEAK, REEXPORT, UPWARD, transitively), memory
outside every image, or memory that needs no rebase (`__TEXT`, `__OBJC_RO`, pages without a chain)? A pointer into a
chain page of an image outside the closure is a **hazard**: that page may still hold its on-disk bytes when the pointer
is followed. A target page that an image of the closure also owns is not a hazard (it is rebased when that image loads)
and is counted separately.

`tests/cache-closure-scan.rb` builds it and runs it on synthetic caches (`tests/gen-closure-scan-fixture.py`): one
with such a pointer (must be reported, exit 1), the same cache without it (must scan clean), and malformed caches
(must be refused with exit 2). With `DYLD_REAL_CACHE_DIR` set it also scans a real cache and prints counts and install
names only. Exit status: 0 clean, 1 hazards or chain errors, 2 unparsable.

Only the structure of the cache is read: load commands (segments, sections, dependencies) and the slide-info chains.
No instruction is read and no cache bytes are printed or stored.

## Result on a real macOS arm64e cache (3,649 images, 13 files, 2026-11-23)

| Measure | Value |
|---|---|
| Pages with a slide chain | 23,263 |
| owned by no image (coalesced GOT and similar) / by one image / by two or more | 221 / 17,042 / 6,000 |
| chain pages overlapping a TEXT, LINKEDIT or OBJC_RO segment | 0 |
| Chain slots (authenticated) | 26,905,776 (9,662,753) |
| Slots whose own address is in no image segment (the global pass; as many as the patch info lists GOT slots, 5,507 of those in 6 image-owned pages, see the end) | 457,863 (99,005 point into some image's chain page) |
| Image-owned slots: self | 19,165,567 |
| in the source's closure | 6,949,888 |
| outside every image | 3,950 |
| into TEXT/OBJC_RO or a page without a chain of an image outside the closure (benign) | 276,910 |
| into a page that an image of the closure also owns | 730 |
| **hazard** | **50,868** |
| libz: own chain pages + global pages | 2 + 221 (223 of 23,263, 0.96%) |
| libSystem closure (incl. weak, upward, re-export): images / chain pages | 597 / 6,323 |

The slot rows add up: 19,165,567 + 6,949,888 + 3,950 + 276,910 + 730 + 50,868 = 26,447,913 image-owned slots, plus
457,863 outside every image segment = 26,905,776.

All 50,868 hazard slots come from three images: `libobjc.A.dylib` (45,873 slots, all in `__OBJC_RW`, pointing at
`__objc_const` over 3,898 distinct pages of 1,269 images), `libswiftPrespecialized.dylib` (4,993 slots over 447 pages of
150 images) and `libramrod.dylib` (2 slots; its `libimg4.dylib` dependency is not in the cache). The 21 dependencies that
do not resolve by install name are all absent from the cache, not aliases. Counting every target page as a hazard even
when a closure image shares it (the stricter reading) gives 51,598 slots. The 730 are also optimistic about weak
dependencies: a weakly linked image that is missing at run time would not rebase its pages.

## What this means

- Rebasing only an image's own pages plus the 221 global pages is **not** safe for any process that loads libobjc:
  its `__OBJC_RW` entries point into pages of images that may never load. Making it safe needs either those ~3,900
  pages processed with libobjc (and an audit of how deep the runtime reads from them) or proof that the runtime
  never dereferences entries of unloaded images.
- 26% of chain pages are shared by two or more images, so any per-image page processing needs a "processed" bitmap
  to avoid rebasing a page twice.
- A libz-style closure contains no hazard, but processes that small are rare: any ObjC process pays the libobjc pages.

Not covered: reads of other images' data through `dlsym` results or the ObjC runtime's own tables at run time. The
scan only sees pointers that are already in the cache. Dependencies are matched by exact install name.

## Lazy slide on the real cache

`tests/real-cache-lazy-check.rb` (opt-in, `DYLD_REAL_CACHE_DIR`) maps the cache with the lazy mapper and checks it against
an independent read of the files. At map time 227 pages are processed: the 221 global pages and 6 image-owned pages
(libobjc, libdyld, ANECompiler, HomeDataModel) that hold 5,507 of the 457,863 GOT slots of the patch info. The GOT override
writes those slots whoever owns the page, and rebasing a page after such a write would read the written pointer as a chain
entry, so the lazy mapper slides them at map time. Sliding libz then processes its 2 pages, sliding the 597 images of the
libSystem closure processes the 6,317 of its 6,323 pages not done yet, every other chain page still equals its file, and the
6,546 processed pages equal the eager mapper's result byte for byte.
