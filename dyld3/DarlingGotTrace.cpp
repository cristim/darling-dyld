#include "DarlingGotTrace.h"

#if defined(__arm64__) || defined(__aarch64__)

#include <errno.h>
#include <mach-o/loader.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef VM_PROT_EXECUTE
#define VM_PROT_EXECUTE 4
#endif

// Design (DARLING_DYLD_TRACE_GOT_MISSES):
//  - Entry, 32 bytes in an executable region (the region pattern of DarlingCollectMissing.cpp (map read-write, write the words,
//    __builtin___clear_cache, read-execute), whose 16-byte trapping entries are written one by one, so it is mirrored, not reused):
//        ldr x16, <info>; ldr x17, <stub>; br x17; nop; .quad info; .quad stub
//    Only x16 and x17 are touched, the intra-procedure-call scratch registers, so every argument register is the caller's.
//  - darling_got_trace_stub (DarlingGotTraceStub.S) sees x16 = the TraceInfo. Logged already: load the original and branch.
//    Otherwise it saves x0-x8, q0-q7, fp and lr, calls darling_got_trace_log, restores them and the stack pointer, and branches.
//    The stack pointer is the caller's at the branch, so stack arguments and variadics survive.
//  - The logger uses write(2) on a stack buffer: no stdio, no malloc, no dyld lock. The caller image comes from a lock-free resolver
//    (see gotTraceSetCallerResolver), so the log line can come from inside malloc or with any lock held.
//  - The region holds all kMaxThunks entries, written once at creation and then read-execute for good; making a thunk only fills its
//    info record (read-write data), under dyld's lock during the override and before the slot that publishes the address is written.

namespace dyld3 {
namespace darling {

struct TraceInfo {
	uint64_t		original;	// Apple's definition: what the thunk jumps to (read by the stub at offset 0)
	const char*		standIn;	// install path of the stand-in
	const char*		symbol;
	volatile uint32_t remaining;	// calls still to log; the stub reads it at offset 24 and branches straight to the original at 0
	uint32_t		limit;		// what remaining started at: 1, or kArgCalls for a symbol of DARLING_DYLD_TRACE_GOT_ARGS
};

static const uint32_t kArgCalls = 4;	// calls logged with their arguments for a symbol of DARLING_DYLD_TRACE_GOT_ARGS
static const size_t kMaxArgSymbols = 16;
static const size_t kEntryBytes = 32;
static const size_t kMaxThunks = 32768;
static const size_t kRegionBytes = kEntryBytes * kMaxThunks;	// 1 MiB: pages are only committed when written
static const size_t kHashSlots = 65536;

static uint8_t* sRegion = nullptr;
static TraceInfo* sInfos = nullptr;
static uint32_t* sByOriginal = nullptr;	// open addressing: index+1 of the info with that original, 0 empty
static size_t sCount = 0;
static GotTraceCallerResolver sResolver = nullptr;
static char sArgList[1024];
static const char* sArgSymbols[kMaxArgSymbols];
static size_t sArgSymbolCount = 0;

void gotTraceSetArgSymbols(const char* list)
{
	strlcpy(sArgList, list, sizeof(sArgList));
	sArgSymbolCount = 0;
	for (char* at = sArgList; *at != '\0' && sArgSymbolCount != kMaxArgSymbols; ) {
		sArgSymbols[sArgSymbolCount++] = at;
		char* comma = strchr(at, ',');
		if ( comma == nullptr )
			break;
		*comma = '\0';
		at = comma + 1;
	}
}

static bool wantsArgs(const char* symbol)
{
	for (size_t i = 0; i != sArgSymbolCount; ++i) {
		if ( strcmp(sArgSymbols[i], symbol) == 0 )
			return true;
	}
	return false;
}

extern "C" void darling_got_trace_stub();
extern "C" void darling_got_trace_log(TraceInfo* info, uintptr_t lr, const uint64_t* x0to7);

static_assert(__builtin_offsetof(TraceInfo, original) == 0, "the stub loads the original at offset 0");
static_assert(__builtin_offsetof(TraceInfo, remaining) == 24, "the stub tests the remaining count at offset 24");
static_assert(sizeof(TraceInfo) == 32, "entries point at records 32 bytes apart");

void gotTraceSetCallerResolver(GotTraceCallerResolver resolver)
{
	sResolver = resolver;
}

static size_t put(char* out, size_t cap, size_t at, const char* s)
{
	for (; *s != '\0' && at < cap; ++s)
		out[at++] = *s;
	return at;
}

static size_t putHex(char* out, size_t cap, size_t at, uint64_t v)
{
	char tmp[16];
	size_t n = 0;
	do { tmp[n++] = "0123456789abcdef"[v & 0xF]; v >>= 4; } while ( v != 0 );
	while ( n != 0 && at < cap )
		out[at++] = tmp[--n];
	return at;
}

extern "C" void darling_got_trace_log(TraceInfo* info, uintptr_t lr, const uint64_t* x0to7)
{
	// take one of the calls still to log; two threads never take the same one
	uint32_t old = info->remaining;
	do {
		if ( old == 0 )
			return;
	} while ( !__atomic_compare_exchange_n(&info->remaining, &old, old - 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED) );
	const uint32_t n = info->limit - old + 1;	// 1-based number of this call
	const int savedErrno = errno;
	char line[2048];
	const size_t cap = sizeof(line) - 1;	// the last byte is the newline
	const char* path = nullptr;
	uintptr_t base = 0;
	const bool found = (sResolver != nullptr) && sResolver(lr, &path, &base) && (path != nullptr);
	if ( n == 1 ) {
		size_t at = put(line, cap, 0, "GOTTRACE ");
		at = put(line, cap, at, info->standIn);
		at = put(line, cap, at, " ");
		at = put(line, cap, at, info->symbol);
		at = put(line, cap, at, " caller=");
		at = put(line, cap, at, found ? path : "?");
		at = put(line, cap, at, "+0x");
		at = putHex(line, cap, at, found ? (uint64_t)(lr - base) : (uint64_t)lr);
		line[at++] = '\n';
		(void)!write(2, line, at);
	}
	if ( info->limit > 1 ) {
		size_t at = put(line, cap, 0, "GOTARGS ");
		at = put(line, cap, at, info->symbol);
		at = put(line, cap, at, " n=");
		at = putHex(line, cap, at, n);
		for (unsigned i = 0; i != 8; ++i) {
			char reg[5] = { ' ', 'x', (char)('0' + i), '=', '\0' };
			at = put(line, cap, at, reg);
			at = put(line, cap, at, "0x");
			at = putHex(line, cap, at, x0to7[i]);
		}
		at = put(line, cap, at, " caller=");
		at = put(line, cap, at, found ? path : "?");
		at = put(line, cap, at, "+0x");
		at = putHex(line, cap, at, found ? (uint64_t)(lr - base) : (uint64_t)lr);
		line[at++] = '\n';
		(void)!write(2, line, at);
	}
	errno = savedErrno;
}

static bool makeRegions()
{
	if ( sRegion != nullptr )
		return true;
	void* region = mmap(nullptr, kRegionBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	void* infos = mmap(nullptr, kMaxThunks * sizeof(TraceInfo), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	void* hash = mmap(nullptr, kHashSlots * sizeof(uint32_t), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if ( (region == MAP_FAILED) || (infos == MAP_FAILED) || (hash == MAP_FAILED) )
		return false;
	// Every entry differs only by the info record it points at, so the whole region is written now and sealed: it is never written
	// again, and no thread can run a thunk while a page is read-write.
	for (size_t i = 0; i != kMaxThunks; ++i)
		gotTraceWriteEntry((uint32_t*)((uint8_t*)region + kEntryBytes * i), (uint64_t)(uintptr_t)((TraceInfo*)infos + i), (uint64_t)(uintptr_t)&darling_got_trace_stub);
	// Linux arm64 syncs the instruction cache for a page when it first becomes executable, not for later rewrites of it
	__builtin___clear_cache((char*)region, (char*)region + kRegionBytes);
	if ( mprotect(region, kRegionBytes, PROT_READ | PROT_EXEC) != 0 )
		return false;
	sInfos = (TraceInfo*)infos;
	sByOriginal = (uint32_t*)hash;
	sRegion = (uint8_t*)region;
	return true;
}

// The eight words (32 bytes) of one entry; the two literals follow the code, so the loads are pc-relative.
void gotTraceWriteEntry(uint32_t* words, uint64_t info, uint64_t stub)
{
	words[0] = 0x58000010u | (4u << 5);	// ldr x16, [pc + 16]  (the info literal)
	words[1] = 0x58000011u | (5u << 5);	// ldr x17, [pc + 20]  (the stub literal, 24 bytes into the entry)
	words[2] = 0xD61F0220u;				// br x17
	words[3] = 0xD503201Fu;				// nop
	memcpy(words + 4, &info, sizeof(info));
	memcpy(words + 6, &stub, sizeof(stub));
}

uintptr_t gotTraceThunk(const char* installPath, const char* symbol, uintptr_t original)
{
	if ( !makeRegions() )
		return 0;
	size_t h = (size_t)((original >> 2) * 0x9E3779B97F4A7C15ULL) & (kHashSlots - 1);
	while ( sByOriginal[h] != 0 ) {
		if ( sInfos[sByOriginal[h] - 1].original == original )
			return (uintptr_t)(sRegion + kEntryBytes * (sByOriginal[h] - 1));
		h = (h + 1) & (kHashSlots - 1);
	}
	if ( sCount == kMaxThunks )
		return 0;
	char* standIn = strdup(installPath);
	char* name = strdup(symbol);
	if ( (standIn == nullptr) || (name == nullptr) )
		return 0;
	TraceInfo& info = sInfos[sCount];
	info.original = original;
	info.standIn = standIn;
	info.symbol = name;
	info.limit = info.remaining = wantsArgs(symbol) ? kArgCalls : 1;
	uint8_t* entry = sRegion + kEntryBytes * sCount;
	++sCount;
	sByOriginal[h] = (uint32_t)sCount;
	// the record is complete before the caller writes the address into a slot, where another thread can reach it
	__atomic_thread_fence(__ATOMIC_RELEASE);
	return (uintptr_t)entry;
}

bool gotTraceOffsetIsCode(const mach_header* mh, uint64_t offset)
{
	if ( (mh == nullptr) || (mh->magic != MH_MAGIC_64) )
		return false;
	const mach_header_64* header = (const mach_header_64*)mh;
	// Section addresses are virtual addresses; a section's place relative to the header is its address minus the address of __TEXT,
	// which is the mach header's own.
	uint64_t textAddr = 0;
	bool haveText = false;
	const uint8_t* cmds = (const uint8_t*)(header + 1);
	uint32_t offsetInCmds = 0;
	for (uint32_t pass = 0; pass != 2; ++pass) {
		offsetInCmds = 0;
		for (uint32_t i = 0; i != header->ncmds; ++i) {
			if ( offsetInCmds + sizeof(load_command) > header->sizeofcmds )
				return false;
			const load_command* lc = (const load_command*)(cmds + offsetInCmds);
			if ( (lc->cmdsize < sizeof(load_command)) || (offsetInCmds + lc->cmdsize > header->sizeofcmds) )
				return false;
			if ( lc->cmd == LC_SEGMENT_64 ) {
				const segment_command_64* seg = (const segment_command_64*)lc;
				if ( lc->cmdsize < sizeof(segment_command_64) + (uint64_t)seg->nsects * sizeof(section_64) )
					return false;
				if ( pass == 0 ) {
					// by name: in a shared cache image __TEXT's fileoff is its place in the cache file, not 0
					if ( (strcmp(seg->segname, "__TEXT") == 0) && !haveText ) {
						textAddr = seg->vmaddr;
						haveText = true;
					}
				}
				else if ( (seg->initprot & VM_PROT_EXECUTE) != 0 ) {
					const section_64* sects = (const section_64*)(seg + 1);
					for (uint32_t s = 0; s != seg->nsects; ++s) {
						const uint32_t type = sects[s].flags & SECTION_TYPE;
						if ( (type == S_ZEROFILL) || (type == S_GB_ZEROFILL) || (type == S_THREAD_LOCAL_ZEROFILL) )
							continue;
						if ( (sects[s].flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) == 0 )
							continue;
						const uint64_t start = sects[s].addr - textAddr;
						if ( (offset >= start) && (offset - start < sects[s].size) )
							return true;
					}
				}
			}
			offsetInCmds += lc->cmdsize;
		}
		if ( !haveText )
			return false;
	}
	return false;
}

} // namespace darling
} // namespace dyld3

#endif // arm64
