# DARLING_DYLD_SHARED_CACHE, DARLING_DYLD_FROM_DARLING, DARLING_DYLD_FROM_CACHE

Per-launch control of the macOS shared cache and of where single images come from. Set them on the guest command (after
`darling shell env ...`), never on the launcher. Read like `DARLING_DYLD_COLLECT_MISSING`: ignored under `issetugid()` and
when the process may not print dyld variables; a value that cannot be read aborts the launch.

| Variable | Values | Effect |
|----------|--------|--------|
| `DARLING_DYLD_SHARED_CACHE` | `auto` (default, also unset or empty), `on` (`1`, `yes`, `true`), `off` (`0`, `no`, `false`), any case | `off`: no cache is mapped or probed and the policy file is not read, whatever `DYLD_SHARED_CACHE_SPLIT_DIR` and `_POLICY` say; images come from the file system. `on`: abort if no cache was mapped. `auto`: today's behaviour |
| `DARLING_DYLD_FROM_DARLING` | colon-separated list | these images load from the Darling prefix even if the cache or the policy has them; aborts naming the image if the file is not in the prefix |
| `DARLING_DYLD_FROM_CACHE` | colon-separated list | these images must come from the cache even if a file exists in the prefix; every entry must match a cache image or dyld aborts at start up; aborts if no cache is mapped |

A list entry is an absolute canonical install name: an exact name (`/usr/lib/libz.1.dylib`), a prefix ending in `/`, or a glob
where `*` matches any run of characters, `/` included. At most 512 entries, 1024 bytes each, 64 KiB in all.

Precedence for one cache image: `FROM_DARLING`, then `FROM_CACHE`, then the policy file (`DYLD_SHARED_CACHE_SPLIT_POLICY`), then
the built-in rule. The same answer feeds the search-path pin and the GOT override of a disk image that stands in for a cache
image. Only a split cache is affected. `FROM_DARLING` looks at `<root><name>` with the first `DYLD_ROOT_PATH` entry (as the load
does), and an exact entry that is not there aborts at start up. A debug line is printed under `DYLD_PRINT_LIBRARIES`
(per overridden image, and the mode) or `DYLD_PRINT_CACHE_POLICY` (every cache image: `policy=... override=... -> cache|disk`).

## Host checks

    ruby tests/darling-cache-control.rb          # parser, matcher, precedence matrix; 31 probes on a scratch copy of dyld3/DarlingCacheControl.cpp
    ruby tests/darling-cache-control-wiring.rb   # the hooks of src/dyld2.cpp compiled with the real parser; 26 probes + 4 pins on a scratch copy
    ruby tests/shared-cache-precedence-wiring.rb # the real loadPhase5load with FROM_DARLING / FROM_CACHE (also run by the probes above)
    ruby tests/patch-info-v4-wiring.rb           # the GOT override skip follows the lists

## Guest check (private prefix, headless)

Plain arm64 program (`/bin/echo`) and the arm64e `h0_zlib_main` (tests/arm64e-link/h0; its libz comes from the cache, UUID
13EDE3A5, or from the prefix, 4BEE96AD) with `DYLD_SHARED_CACHE_SPLIT_DIR` pointing at an arm64e split cache: each variable
value, the aborts and the debug lines. Needs a real cache; not part of CI.
