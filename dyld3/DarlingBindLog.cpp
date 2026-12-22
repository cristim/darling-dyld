#include "DarlingBindLog.h"

#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

namespace dyld {
	extern void halt(const char* message) __attribute__((noreturn));
}

// One line per distinct (symbol, provider, binder), appended as it is first seen so a crash leaves a complete file.
// Open addressing set of strdup'ed keys; no printf family (dyld runs before libc's locale state is usable).
namespace dyld3 {
namespace darling {

static const char* sPath = nullptr;
static int sFd = -1;
static const char** sKeys = nullptr;
static size_t sCapacity = 0;
static size_t sUsed = 0;

static uint64_t hashKey(const char* key)
{
	uint64_t h = 1469598103934665603ULL;
	for (; *key != '\0'; ++key)
		h = (h ^ (uint8_t)*key) * 1099511628211ULL;
	return h;
}

static void grow()
{
	const size_t newCapacity = sCapacity ? sCapacity * 2 : 4096;
	const char** keys = (const char**)calloc(newCapacity, sizeof(const char*));
	if ( keys == nullptr )
		dyld::halt("DARLING_DYLD_LOG_BINDS: out of memory");
	for (size_t i = 0; i != sCapacity; ++i) {
		if ( sKeys[i] == nullptr )
			continue;
		size_t j = hashKey(sKeys[i]) & (newCapacity - 1);
		while ( keys[j] != nullptr )
			j = (j + 1) & (newCapacity - 1);
		keys[j] = sKeys[i];
	}
	free(sKeys);
	sKeys = keys;
	sCapacity = newCapacity;
}

void bindLogEnable(const char* outputPath)
{
	if ( (outputPath != nullptr) && (outputPath[0] != '\0') )
		sPath = strdup(outputPath);
}

bool bindLogEnabled()
{
	return sPath != nullptr;
}

void bindLogRecord(const char* symbol, const char* provider, const char* binder)
{
	if ( (sPath == nullptr) || (symbol == nullptr) || (provider == nullptr) || (binder == nullptr) )
		return;
	const size_t a = strlen(symbol), b = strlen(provider), c = strlen(binder);
	char* line = (char*)malloc(a + b + c + 3);
	if ( line == nullptr )
		dyld::halt("DARLING_DYLD_LOG_BINDS: out of memory");
	memcpy(line, symbol, a);
	line[a] = '\t';
	memcpy(line + a + 1, provider, b);
	line[a + 1 + b] = '\t';
	memcpy(line + a + b + 2, binder, c);
	line[a + b + c + 2] = '\0';
	if ( (sUsed + 1) * 2 > sCapacity )
		grow();
	size_t i = hashKey(line) & (sCapacity - 1);
	while ( sKeys[i] != nullptr ) {
		if ( strcmp(sKeys[i], line) == 0 ) {
			free(line);
			return;
		}
		i = (i + 1) & (sCapacity - 1);
	}
	sKeys[i] = line;
	++sUsed;
	if ( sFd < 0 ) {
		sFd = open(sPath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0644);
		if ( sFd < 0 )
			dyld::halt("DARLING_DYLD_LOG_BINDS: cannot open the output file");
	}
	line[a + b + c + 2] = '\n';	// the key is rewritten with its newline only for the write; the set keeps the bytes before it
	const ssize_t written = write(sFd, line, a + b + c + 3);
	line[a + b + c + 2] = '\0';
	if ( (written < 0) || ((size_t)written != a + b + c + 3) )
		dyld::halt("DARLING_DYLD_LOG_BINDS: short write to the output file");
}

} // namespace darling
} // namespace dyld3
