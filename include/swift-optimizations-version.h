// The version rule for _dyld_swift_optimizations_version(); a header so a host test can compile it without dyld.
#ifndef SWIFT_OPTIMIZATIONS_VERSION_H
#define SWIFT_OPTIMIZATIONS_VERSION_H

#include <stdint.h>
#include <string.h>

enum SwiftTablesMode { kSwiftTablesOff, kSwiftTablesShadow, kSwiftTablesOn };

// DARLING_DYLD_SWIFT_TABLES value: "1" is on, "shadow" is shadow, anything else (unset, "0", unknown) is off.
static inline SwiftTablesMode swiftTablesModeFromEnv(const char* value)
{
	if ( value == nullptr )
		return kSwiftTablesOff;
	if ( strcmp(value, "1") == 0 )
		return kSwiftTablesOn;
	if ( strcmp(value, "shadow") == 0 )
		return kSwiftTablesShadow;
	return kSwiftTablesOff;
}

// Swift reads the version once and then skips cache conformance sections only while no image is overridden, so
// version 1 is safe only where the overridden flag is already true. The switch off is the true version-0 baseline.
static inline uint32_t swiftOptimizationsVersion(SwiftTablesMode mode, bool someImageOverridden)
{
	return ( (mode != kSwiftTablesOff) && someImageOverridden ) ? 1 : 0;
}

#endif
