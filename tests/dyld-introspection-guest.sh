#!/usr/bin/env bash
# usage: dyld-introspection-guest.sh OUT SDK_SYSROOT : compile tests/dyld-introspection-guest.c as an arm64 Darwin binary.
# The SDK does not ship dyld_introspection.h, so the repo's copy is included; the functions bind from libdyld at run time.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
clang -w -target aarch64-apple-darwin20 -mmacosx-version-min=11.0 -fblocks -arch arm64 -isysroot "$2" \
  -Wl,-undefined,dynamic_lookup "$here/dyld-introspection-guest.c" -o "$1"
