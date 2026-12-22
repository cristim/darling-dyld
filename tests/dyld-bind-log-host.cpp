// Host check of dyld3/DarlingBindLog.cpp: dedupe, disabled mode writes nothing, three columns, append across calls.
#include "DarlingBindLog.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

namespace dyld { void halt(const char* m) { fprintf(stderr, "halt: %s\n", m); exit(3); } }

static int failures = 0;
#define CHECK(cond, what) do { if ( cond ) printf("CHECK ok %s\n", what); else { printf("FAIL %s\n", what); ++failures; } } while (0)

static int lines(const char* path, char* all, size_t cap)
{
	FILE* f = fopen(path, "r");
	if ( !f ) { all[0] = 0; return -1; }
	size_t n = fread(all, 1, cap - 1, f); all[n] = 0; fclose(f);
	int count = 0;
	for (size_t i = 0; i != n; ++i) if ( all[i] == '\n' ) ++count;
	return count;
}

int main(int argc, char** argv)
{
	using namespace dyld3::darling;
	const char* path = argv[1];
	char all[1 << 16];
	unlink(path);
	CHECK(!bindLogEnabled(), "off before enable");
	bindLogRecord("_a", "/usr/lib/p", "/usr/lib/b");
	CHECK(access(path, F_OK) != 0, "disabled: no file created");
	bindLogEnable(path);
	CHECK(bindLogEnabled(), "on after enable");
	bindLogRecord("_a", "/usr/lib/p", "/usr/lib/b");
	bindLogRecord("_a", "/usr/lib/p", "/usr/lib/b");
	bindLogRecord("_a", "/usr/lib/p", "/usr/lib/c");
	bindLogRecord("_a", "/usr/lib/q", "/usr/lib/b");
	bindLogRecord("_z", "/usr/lib/p", "/usr/lib/b");
	CHECK(lines(path, all, sizeof all) == 4, "four distinct lines for five records");
	CHECK(strstr(all, "_a\t/usr/lib/p\t/usr/lib/b\n") == all, "columns: symbol, provider, binder");
	for (int i = 0; i != 20000; ++i) {	// forces the set to grow several times
		char sym[32]; snprintf(sym, sizeof sym, "_sym%d", i);
		bindLogRecord(sym, "/usr/lib/p", "/usr/lib/b");
		bindLogRecord(sym, "/usr/lib/p", "/usr/lib/b");
	}
	static char big[1 << 22];
	CHECK(lines(path, big, sizeof big) == 4 + 20000, "20000 more distinct lines after growth, none duplicated");
	printf(failures ? "RESULT failed\n" : "RESULT ok\n");
	return failures != 0;
}
