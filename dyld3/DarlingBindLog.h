// DARLING_DYLD_LOG_BINDS=<file>: append one TAB-separated line "symbol, providing image, binding image" for every distinct
// bind dyld resolves, as it resolves it. A diagnostic for counting what a program binds from which library; names only, and
// nothing differs when the variable is unset.
#ifndef DarlingBindLog_h
#define DarlingBindLog_h

namespace dyld3 {
namespace darling {

// Turns the log on; `outputPath` is opened for append at the first record. Called once, while the environment is read.
void bindLogEnable(const char* outputPath);
bool bindLogEnabled();

// Records (symbol, provider, binder) once per process. Install names (or paths when an image has none) of both images.
void bindLogRecord(const char* symbol, const char* provider, const char* binder);

} // namespace darling
} // namespace dyld3

#endif
