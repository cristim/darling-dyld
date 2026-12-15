// DARLING split-cache GOT trace (DARLING_DYLD_TRACE_GOT_MISSES=1): a diagnostic. When no Darling image defines an export of a
// stand-in that cache code reaches through the coalesced GOT, the slot keeps Apple's own definition. For a CODE export this mode
// points the slot at a per-(stand-in, symbol) thunk instead; the first call through a slot writes one line to stderr and the thunk
// then jumps to Apple's definition, so behaviour is unchanged. arm64 only. Never on unless the variable is set.
#ifndef DarlingGotTrace_h
#define DarlingGotTrace_h

#include <stddef.h>
#include <stdint.h>

#if defined(__arm64__) || defined(__aarch64__)

struct mach_header;

namespace dyld3 {
namespace darling {

// True when the byte `offsetFromMachHeader` bytes into the image whose (mapped) mach header is `mh` lies in a section that holds
// instructions of an executable segment. False for data, and for anything it cannot place in a section: unsure means data.
bool gotTraceOffsetIsCode(const mach_header* mh, uint64_t offsetFromMachHeader);

// Resolves a code address to the image that contains it, without taking any lock: the path and the image's mach header address.
typedef bool (*GotTraceCallerResolver)(uintptr_t address, const char** path, uintptr_t* machHeader);
void gotTraceSetCallerResolver(GotTraceCallerResolver resolver);

// DARLING_DYLD_TRACE_GOT_ARGS: a comma separated list (at most 16 names, Mach-O spelling). A thunk of one of these symbols logs its
// first 4 calls with x0-x7 (a GOTARGS line each), not just the first. Call before any thunk is made.
void gotTraceSetArgSymbols(const char* list);

// Returns the address of the trace thunk for `symbol` of the stand-in `installPath` whose definition is at `original`, or 0 when
// the thunks cannot be made (the caller then keeps the original). The same original gives the same thunk.
uintptr_t gotTraceThunk(const char* installPath, const char* symbol, uintptr_t original);

// Writes the 32 bytes of one entry (exposed for the host test).
void gotTraceWriteEntry(uint32_t* words, uint64_t info, uint64_t stub);

} // namespace darling
} // namespace dyld3

#endif // arm64

#endif
