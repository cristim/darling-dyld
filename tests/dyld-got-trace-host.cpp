// Host check of dyld3/DarlingGotTrace.cpp and DarlingGotTraceStub.S (DARLING_DYLD_TRACE_GOT_MISSES), run natively on ARM64 Linux:
// the code/data classification of a target by section, the entry words, and a real call through a thunk (arguments in registers
// and on the stack, floating point, the return value, one log line only, a clean stack).
// usage: clang++ -std=gnu++17 -I dyld3 -I tests/gottrace-host-shim tests/dyld-got-trace-host.cpp dyld3/DarlingGotTrace.cpp dyld3/DarlingGotTraceStub.S
#include "DarlingGotTrace.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <mach-o/loader.h>

using namespace dyld3::darling;

static int sFailures = 0;
#define CHECK(c) do { if ( !(c) ) { fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #c); ++sFailures; } } while (0)

struct Image {
	alignas(8) uint8_t bytes[1024];
	uint32_t used = 0;
	mach_header_64* header() { return (mach_header_64*)bytes; }
	Image() { memset(bytes, 0, sizeof(bytes)); header()->magic = MH_MAGIC_64; used = sizeof(mach_header_64); }
	segment_command_64* segment(const char* name, uint64_t vmaddr, uint64_t fileoff, int prot, uint32_t nsects) {
		segment_command_64* seg = (segment_command_64*)(bytes + used);
		seg->cmd = LC_SEGMENT_64;
		seg->cmdsize = sizeof(segment_command_64) + nsects * sizeof(section_64);
		strncpy(seg->segname, name, 15);
		seg->vmaddr = vmaddr; seg->vmsize = 0x4000; seg->fileoff = fileoff; seg->filesize = 0x4000; seg->initprot = prot; seg->nsects = nsects;
		used += seg->cmdsize; header()->ncmds++; header()->sizeofcmds += seg->cmdsize;
		return seg;
	}
	static void section(segment_command_64* seg, uint32_t index, const char* name, uint64_t addr, uint64_t size, uint32_t flags) {
		section_64* s = (section_64*)(seg + 1) + index;
		strncpy(s->sectname, name, 15); strncpy(s->segname, seg->segname, 15);
		s->addr = addr; s->size = size; s->flags = flags;
	}
};

static int sCalls = 0;
static long target(long a, long b, long c, long d, long e, long f, long g, long h, long i, long j, double x, double y, double q2, double q3, double q4, double q5, double q6, double q7)
{
	++sCalls;
	return a + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * h + 9 * i + 10 * j + (long)(x * 100) + (long)(y * 1000) + (long)(q2 * 11) + (long)(q3 * 13) + (long)(q4 * 17) + (long)(q5 * 19) + (long)(q6 * 23) + (long)(q7 * 29);
}

static long argTarget(long a, long b, long c, long d, long e, long f, long g, long h)
{
	return a ^ (b << 1) ^ (c << 2) ^ (d << 3) ^ (e << 4) ^ (f << 5) ^ (g << 6) ^ (h << 7);
}

static bool resolver(uintptr_t address, const char** path, uintptr_t* machHeader)
{
	*path = "/lib/test.dylib";
	*machHeader = address & ~(uintptr_t)0xfff;
	return true;
}

int main()
{
	// classification: a Mach-O image whose __TEXT starts at 0x180000000
	Image img;
	const uint64_t base = 0x180000000ULL;
	segment_command_64* text = img.segment("__TEXT", base, 0, 5, 4);
	Image::section(text, 0, "__text", base + 0x1000, 0x800, S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS);
	Image::section(text, 1, "__stubs", base + 0x1800, 0x100, 8 /* S_SYMBOL_STUBS */ | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS);
	Image::section(text, 2, "__const", base + 0x2000, 0x100, 0);
	Image::section(text, 3, "__cstring", base + 0x2100, 0x100, 2);
	segment_command_64* data = img.segment("__DATA", base + 0x4000, 0x4000, 3, 1);
	Image::section(data, 0, "__data", base + 0x4000, 0x100, S_ATTR_SOME_INSTRUCTIONS);	// instructions flag in a non-executable segment: data
	const mach_header* mh = (const mach_header*)img.bytes;
	CHECK(gotTraceOffsetIsCode(mh, 0x1000));
	CHECK(gotTraceOffsetIsCode(mh, 0x17ff));
	CHECK(!gotTraceOffsetIsCode(mh, 0x1900));	// past __stubs
	CHECK(gotTraceOffsetIsCode(mh, 0x1800));
	CHECK(!gotTraceOffsetIsCode(mh, 0x2000));	// __const in __TEXT
	CHECK(!gotTraceOffsetIsCode(mh, 0x2100));
	CHECK(!gotTraceOffsetIsCode(mh, 0x4000));	// __DATA
	CHECK(!gotTraceOffsetIsCode(mh, 0x500));	// no section
	CHECK(!gotTraceOffsetIsCode(nullptr, 0x1000));
	Image bad; bad.header()->magic = 0;
	CHECK(!gotTraceOffsetIsCode((const mach_header*)bad.bytes, 0x1000));
	Image truncated; truncated.segment("__TEXT", base, 0, 5, 1); truncated.header()->sizeofcmds -= 8;
	CHECK(!gotTraceOffsetIsCode((const mach_header*)truncated.bytes, 0x10));

	// a shared cache image: __TEXT's fileoff is its place in the cache file, and other segments follow
	{
		Image cached;
		segment_command_64* t = cached.segment("__TEXT", base, 0x5000000, 5, 1);
		Image::section(t, 0, "__text", base + 0x1000, 0x800, S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS);
		cached.segment("__DATA_CONST", base + 0x4000, 0x5004000, 3, 0);
		cached.segment("__LINKEDIT", base + 0x8000, 0x5008000, 1, 0);
		CHECK(gotTraceOffsetIsCode((const mach_header*)cached.bytes, 0x1000));
		CHECK(!gotTraceOffsetIsCode((const mach_header*)cached.bytes, 0x4000));
	}

	// entry words
	uint32_t words[8];
	gotTraceWriteEntry(words, 0x1122334455667788ULL, 0x99aabbccddeeff00ULL);
	CHECK(words[0] == 0x58000090u);	// ldr x16, [pc + 16]
	CHECK(words[1] == 0x580000b1u);	// ldr x17, [pc + 20]
	CHECK(words[2] == 0xD61F0220u);	// br x17
	uint64_t lits[2]; memcpy(lits, words + 4, 16);
	CHECK(lits[0] == 0x1122334455667788ULL && lits[1] == 0x99aabbccddeeff00ULL);

	// a real call through a thunk, with stderr captured
	gotTraceSetCallerResolver(&resolver);
	int pipefd[2];
	assert(pipe(pipefd) == 0);
	const int savedErr = dup(2);
	dup2(pipefd[1], 2);
	uintptr_t thunk = gotTraceThunk("/stand/in.dylib", "_sym", (uintptr_t)&target);
	CHECK(thunk != 0);
	CHECK(gotTraceThunk("/stand/in.dylib", "_sym", (uintptr_t)&target) == thunk);
	CHECK(gotTraceThunk("/stand/in.dylib", "_other", (uintptr_t)&resolver) != thunk);
	auto call = (long (*)(long, long, long, long, long, long, long, long, long, long, double, double, double, double, double, double, double, double))thunk;
	const long expected = 1 + 2 * 2 + 3 * 3 + 4 * 4 + 5 * 5 + 6 * 6 + 7 * 7 + 8 * 8 + 9 * 9 + 10 * 10 + 150 + 2500 + 22 + 39 + 68 + 95 + 138 + 203;
	long r1 = call(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 1.5, 2.5, 2, 3, 4, 5, 6, 7);
	long r2 = call(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 1.5, 2.5, 2, 3, 4, 5, 6, 7);
	// the sealed region is prefilled: all 32768 entries have the same code words, and info literals one record (32 bytes) apart
	{
		const uintptr_t third = gotTraceThunk("/s", "_a", (uintptr_t)&main);
		const uint8_t* base = (const uint8_t*)thunk;
		// thunk is entry 0 (the first one made); entries follow at 32 bytes
		uint64_t info0, stub0;
		memcpy(&info0, base + 16, 8); memcpy(&stub0, base + 24, 8);
		bool all = true;
		for (size_t i = 0; i != 32768; ++i) {
			const uint8_t* e = base + 32 * i;
			uint64_t info, stub;
			memcpy(&info, e + 16, 8); memcpy(&stub, e + 24, 8);
			all &= (((const uint32_t*)e)[0] == 0x58000090u) && (((const uint32_t*)e)[1] == 0x580000b1u) && (((const uint32_t*)e)[2] == 0xD61F0220u)
				&& (info == info0 + 32 * i) && (stub == stub0);
		}
		CHECK(all);
		CHECK(third == (uintptr_t)base + 32 * 2);	// the third thunk made is entry 2
	}
	dup2(savedErr, 2);
	close(savedErr);
	close(pipefd[1]);
	char buf[4096];
	ssize_t n = read(pipefd[0], buf, sizeof(buf) - 1);
	buf[n > 0 ? n : 0] = '\0';
	CHECK(r1 == expected && r2 == expected);
	CHECK(sCalls == 2);
	CHECK(strncmp(buf, "GOTTRACE /stand/in.dylib _sym caller=/lib/test.dylib+0x", 55) == 0);
	CHECK(strchr(buf, '\n') == buf + n - 1);	// exactly one line
	// DARLING_DYLD_TRACE_GOT_ARGS: the first 4 calls of a listed symbol log x0-x7; the first of them also logs the GOTTRACE line
	{
		gotTraceSetArgSymbols("_other,_args,_third");
		int p2[2];
		assert(pipe(p2) == 0);
		const int saved = dup(2);
		dup2(p2[1], 2);
		const uintptr_t t = gotTraceThunk("/stand/in.dylib", "_args", (uintptr_t)&argTarget);
		auto f = (long (*)(long, long, long, long, long, long, long, long))t;
		long sum = 0;
		for (int i = 0; i != 6; ++i)
			sum += f(0x10 + i, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80 + i);
		dup2(saved, 2);
		close(saved);
		close(p2[1]);
		char out[8192];
		ssize_t m = read(p2[0], out, sizeof(out) - 1);
		out[m > 0 ? m : 0] = '\0';
		long want = 0;
		for (int i = 0; i != 6; ++i)
			want += argTarget(0x10 + i, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80 + i);
		CHECK(sum == want);
		int lines = 0;
		for (const char* c = out; *c; ++c)
			lines += (*c == '\n');
		CHECK(lines == 5);	// one GOTTRACE and four GOTARGS, none for calls 5 and 6
		CHECK(strncmp(out, "GOTTRACE /stand/in.dylib _args caller=", 38) == 0);
		CHECK(strstr(out, "GOTARGS _args n=1 x0=0x10 x1=0x20 x2=0x30 x3=0x40 x4=0x50 x5=0x60 x6=0x70 x7=0x80 caller=/lib/test.dylib+0x") != nullptr);
		CHECK(strstr(out, "GOTARGS _args n=4 x0=0x13 x1=0x20 x2=0x30 x3=0x40 x4=0x50 x5=0x60 x6=0x70 x7=0x83 caller=") != nullptr);
		CHECK(strstr(out, "n=5") == nullptr);
		if ( sFailures != 0 )
			fprintf(stderr, "args log: %s\n", out);
	}
	if ( sFailures == 0 )
		printf("ok\n");
	else
		fprintf(stderr, "log: %s\n", buf);
	return sFailures != 0;
}
