/*
 * Missing-symbol tracing for Darling.
 *
 * DARLING_MISSING_SYMBOLS=log makes dyld append one JSON line per unresolved
 * import to a per-process file before it reports the usual "Symbol not found"
 * error. Unset or empty leaves dyld's behaviour unchanged.
 */

#ifndef __DYLD_MISSING_SYMBOL_TRACE_H__
#define __DYLD_MISSING_SYMBOL_TRACE_H__

#include <stdint.h>
#include <stddef.h>

class ImageLoader;

namespace mst {

extern bool gEnabled;

extern bool gScanActive;
extern bool gScanBudgetHit;

void noteScanVisit();
void beginScanImport();
bool scanNameInPool(const char* name, size_t available);
bool scanControlFailure();
bool scanLookupSeen(const ImageLoader* image, const char* name, bool searchReExports);
void unsupportedScan();

// Reads DARLING_MISSING_SYMBOLS once. When it is "log", opens and validates
// the log directory, and halts if that fails.
void init(const char* envp[]);

void recordMissing(const char* symbol, const char* referencedFrom, const char* expectedIn);

// Records the triggering miss, then runs the first-miss scan once per process.
void recordAndScan(const char* symbol, const char* referencedFrom, const char* expectedIn);

inline bool enabled()
{
	return gEnabled;
}

// Called right before each throwSymbolNotFound, with the same arguments.
inline void onMissing(const char* symbol, const char* referencedFrom, const char* expectedIn)
{
	if ( gEnabled )
		recordMissing(symbol, referencedFrom, expectedIn);
}

inline void onCompressedMissing(const char* symbol, const char* referencedFrom, const char* expectedIn)
{
	if ( gEnabled )
		recordAndScan(symbol, referencedFrom, expectedIn);
}

} // namespace mst

#endif // __DYLD_MISSING_SYMBOL_TRACE_H__
