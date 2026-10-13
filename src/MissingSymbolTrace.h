/*
 * Missing-symbol tracing for Darling.
 *
 * DARLING_MISSING_SYMBOLS=log makes dyld append one JSON line per unresolved
 * import to a per-process file before it reports the usual "Symbol not found"
 * error. Unset or empty leaves dyld's behaviour unchanged.
 */

#ifndef __DYLD_MISSING_SYMBOL_TRACE_H__
#define __DYLD_MISSING_SYMBOL_TRACE_H__

namespace mst {

extern bool gEnabled;

// Reads DARLING_MISSING_SYMBOLS once. When it is "log", opens and validates
// the log directory, and halts if that fails.
void init(const char* envp[]);

inline bool enabled()
{
	return gEnabled;
}

} // namespace mst

#endif // __DYLD_MISSING_SYMBOL_TRACE_H__
