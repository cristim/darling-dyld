# Split cache: redirecting the cache's imports to Darling's libraries

This page extends `doc/split-cache.md` (added by #43). It describes what dyld does when a library comes from Darling while other libraries in the same process come from the macOS split cache.

## What the override does

Images in the cache import functions and data through a table the cache builder prepared. Those entries point at the cache's own copy of each library. If Darling provides a library from disk in place of the cache's copy, the cache's other images would still call Apple's copy, which is never loaded and never initialised.

So once the launch has bound the main program and its inserted libraries (before any initializer runs), and again at the end of each `dlopen`, dyld goes through the libraries Darling provides in place of cache images and points the cache's entries for them at the library actually loaded. For each symbol:

- if the loaded Darling library exports it, the entry now points there;
- if it does not, the entry points at a library re-exported with it that defines the symbol;
- for an Objective-C class that neither defines, during the launch pass (before the Objective-C runtime registers), the entry points at another Darling library that stands in for a cache image and defines the class (`dyld: objc class <class> of <library> is defined by <image>, not by its stand-in` under `DYLD_PRINT_CACHE_POLICY=1`); in a later pass the cache's class stays, and dyld says so once (`dyld: objc class <class> of <library> keeps the cache's class: ...`);
- if none does, the cache's own definition stays (the entry is not redirected, and counted as missing).

The same pass rewrites the plain pointers to those symbols in the cache images that are in the process (for example CoreFoundation's static allocator, which holds `_malloc` and `_free`). A cache image that an earlier pass has seen may have run already, so when a Darling library appears later, that image keeps the cache's pointers. Cache images that are not loaded are not touched.

This is automatic. It runs only when the process has a split cache with this kind of patch table and at least one cache image loaded. Libraries on the policy list (they come from the cache) are skipped. A damaged patch table stops the process with a message naming the library.

## Log lines

Most lines appear only with `DYLD_PRINT_SEGMENTS=1`.

- `dyld: patched <library> <symbol> -> <image>`: one symbol redirected.
- `dyld: split cache GOT override: neither <library> nor a library re-exported with it defines <symbol>, the cache's own definition stays`: Darling lacks that symbol.
- `dyld: split cache GOT override: <library>: N export(s) that no Darling image defines keep the cache's definition (first: ...)`: the same, one line per library. Printed with `DYLD_PRINT_SEGMENTS=1` or `DYLD_PRINT_CACHE_POLICY=1`.
- `dyld: split cache plain override: <library>: N cache image(s) in the process have run already and keep the cache's own pointers to its exports`: see above. Same options.
- `dyld: split cache GOT override: patched=N missing=N unexplained=N plain-patched=N plain-missing=N plain-unexplained=N (locations, all exporters so far)`: the totals. Without the option it is printed only when this pass left locations it could not explain.
- `dyld: locations of '<symbol>' have an export kind (<n>) that is not understood, left as the cache's pointers` and `dyld: <kind> of '<symbol>' has an encoding that cannot be explained (flags 0x<n>), left as the cache's pointer`: dyld met a table entry it does not handle and left it alone. Both appear only with `DYLD_PRINT_SEGMENTS=1` or `DYLD_PRINT_CACHE_POLICY=1`. Objective-C class exports (kind 8) are redirected only to an arm64e image that defines the class (unless pointer authentication is disabled); otherwise the cache's pointer stays, and with `DYLD_PRINT_SEGMENTS=1` or `DYLD_PRINT_CACHE_POLICY=1` a line says so.

A high `missing` count is normal: it counts slots of symbols the cache's libraries use that Darling does not provide. The per-symbol lines name them.

## Troubleshooting

- A crash inside a cache image, or a call that lands in an image that was never loaded, usually means a cache image reaches a function that Darling's library lacks, so the cache's own copy runs uninitialised. Serve that library from the cache too (add it to the policy), or add the missing function to Darling.
- To list every symbol an application needs that nothing provides, run it with `DARLING_DYLD_COLLECT_MISSING=<file>` (already in the main branch, see `tests/README-collect-missing.md`). dyld appends one line per missing symbol to the file and keeps going; calling a missing function stops the program naming the symbol, and reading a missing data symbol faults.
