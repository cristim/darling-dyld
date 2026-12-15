// Darling-only: cumulative dyld cost counters, on with DARLING_DYLD_TIMING=1. Printed after each dlopen's GOT-override pass and at exit of launch.
#pragma once
#include <stdint.h>
#include <mach/mach_time.h>
struct DarlingTimingCounter { uint64_t ticks; uint64_t calls; uint64_t items; };
struct DarlingTimingState {
	DarlingTimingCounter tsd;        // rewriteDiskTSDReads + mprotect + clear_cache per executable segment; items = bytes scanned
	DarlingTimingCounter tsdHits;    // items = instructions rewritten
	DarlingTimingCounter override_;  // whole overrideSplitCacheGotSlots; items = exporter records entered
	DarlingTimingCounter resolve;    // resolve block (findExportedSymbolAddress + siblings); items = failed lookups
	DarlingTimingCounter fixups;     // doApplyFixups; items = imports
	DarlingTimingCounter noload;     // dlopen(RTLD_NOLOAD) load(); items = calls that found no image
	DarlingTimingCounter stats;      // dyld3::stat (dyld only)
	DarlingTimingCounter realpaths;  // realpath in findInSharedCacheImageBySpelling
	DarlingTimingCounter fixupsAlloc;// calls where imports > 128 (vm_allocate taken); items = bytes
};
extern bool gDarlingTimingOn;
extern DarlingTimingState gDarlingTiming;
struct DarlingScopedTick {
	DarlingTimingCounter* c; uint64_t t0; uint64_t n;
	DarlingScopedTick(DarlingTimingCounter* counter, uint64_t items=0) : c(gDarlingTimingOn ? counter : nullptr), t0(c ? mach_absolute_time() : 0), n(items) {}
	~DarlingScopedTick() { if ( c ) { c->ticks += mach_absolute_time() - t0; ++c->calls; c->items += n; } }
};
