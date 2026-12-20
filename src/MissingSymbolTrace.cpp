/*
 * Missing-symbol tracing for Darling: settings, log directory and records.
 *
 * Record: {"v":1,"kind":"missing","sym":...,"lib":...,"from":...,"arch":...}, one line per
 * write(2). Bytes outside printable ASCII are written as \u00XX, one escape per byte, so each
 * line is ASCII JSON whatever the guest's names contain.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <_simple.h>

#include "dyld2.h"
#include "dyldLibSystemInterface.h"
#include "MissingSymbolTrace.h"

namespace mst {

bool gEnabled = false;
bool gScanActive = false;
bool gScanBudgetHit = false;

static const char kDefaultLogSubdir[] = "Library/Logs/Darling/MissingSymbols";

// A name or path at or above its cap is never cut: the record becomes "truncated".
static const size_t MST_MAX_RECORDS = 4096;
static const size_t MST_MAX_NAME    = 4096;
static const size_t MST_MAX_PATH    = 1024;
static const size_t MST_MAX_LOG     = 16 * 1024 * 1024;
static const size_t MST_MAX_RECORD  = 6 * (MST_MAX_NAME + MST_MAX_PATH + MST_MAX_PATH) + 64;
static const size_t MST_MAX_EXE     = 64;
static const unsigned MST_NAME_RETRIES = 16;

// Candidate iterations and memo probes share the signed traversal budget.
static const uint64_t MST_MAX_VISITS = 1000000;
static const uint64_t MST_MAX_IMPORTS = 1000000;
static const size_t MST_LOOKUP_SLOTS = 4096;
// Cleaned per scan; a collision drops one name (documented, not a security boundary).
static const size_t MST_DEDUPE_SLOTS = 4096;

#if __arm64e__
static const char kArch[] = "arm64e";
#elif __arm64__
static const char kArch[] = "arm64";
#elif __x86_64__
static const char kArch[] = "x86_64";
#elif __i386__
static const char kArch[] = "i386";
#else
#error unknown architecture
#endif

static const char kFraming[] = "{\"v\":1,\"kind\":\"missing\",\"sym\":\"\",\"lib\":\"\",\"from\":\"\",\"arch\":\"\"}\n";
static const char kFinal[] = "{\"v\":1,\"kind\":\"truncated\"}\n";
static const char kScanSkipped[] = "{\"v\":1,\"kind\":\"scan_skipped\"}\n";
static const char kScanBudget[] = "{\"v\":1,\"kind\":\"truncated\",\"reason\":\"scan_budget\"}\n";
static const size_t MST_TERMINAL_RESERVE = sizeof(kScanSkipped) + sizeof(kFinal) - 2;
static_assert(MST_TERMINAL_RESERVE >= sizeof(kScanBudget) - 1, "terminal reserve must fit the budget marker");
static_assert(6 * ((MST_MAX_NAME - 1) + 2 * (MST_MAX_PATH - 1)) + (sizeof(kFraming) - 1) + (sizeof(kArch) - 1) <= MST_MAX_RECORD,
              "record buffer too small for the longest escaped record");

static int    sDirFd = -1;
static uint32_t sDirOwner;
static int    sLogFd = -1;
static bool   sStopped;
static size_t sLogBytes;
static size_t sRecords;
static char   sRecord[MST_MAX_RECORD];

static bool   sScanned;         // the first-miss image scan already ran
static uint64_t sScanVisits;
struct ScanLookupSlot {
	const ImageLoader* image;
	const char* name;
	uint32_t generation;
	bool searchReExports;
};
static ScanLookupSlot sScanLookups[MST_LOOKUP_SLOTS];
static uint32_t sScanLookupGeneration;
static uint64_t sScanImports;
static bool sScanUnsupported;
struct DedupeSlot { uint64_t hash; bool used; };
static DedupeSlot sDedupe[MST_DEDUPE_SLOTS];

// Darling's stat reports every file as owned by the emulated uid, so owner checks
// read the Linux owner with statx and compare it with the Linux euid.
extern "C" int __linux_syscall(int nr, long a1, long a2, long a3, long a4, long a5, long a6);
#if __arm64__
static const int kLinuxStatx = 291, kLinuxGeteuid = 175;
#elif __x86_64__
static const int kLinuxStatx = 332, kLinuxGeteuid = 107;
#elif __i386__
static const int kLinuxStatx = 383, kLinuxGeteuid = 201;
#endif
static const long kLinuxAtEmptyPath = 0x1000;
static const unsigned kLinuxStatxMode = 0x2, kLinuxStatxUid = 0x8;

struct LinuxStatx
{
	uint32_t mask, blksize;
	uint64_t attributes;
	uint32_t nlink, uid, gid;
	uint16_t mode;
	uint8_t  rest[226];
};
static_assert(sizeof(LinuxStatx) == 256, "struct statx is 256 bytes");

// Returns 0, or a positive Linux errno.
static int linuxOwner(int fd, uint32_t* uid, uint32_t* mode)
{
	LinuxStatx stx;
	int rc = __linux_syscall(kLinuxStatx, fd, (long)"", kLinuxAtEmptyPath, kLinuxStatxMode | kLinuxStatxUid, (long)&stx, 0);
	if ( rc < 0 )
		return -rc;
	if ( (stx.mask & (kLinuxStatxMode | kLinuxStatxUid)) != (kLinuxStatxMode | kLinuxStatxUid) )
		return EIO;
	*uid = stx.uid;
	*mode = stx.mode;
	return 0;
}

static uint32_t linuxEuid()
{
	return (uint32_t)__linux_syscall(kLinuxGeteuid, 0, 0, 0, 0, 0, 0);
}

static void __attribute__((noreturn)) dirFail(const char* reason, const char* path, int err)
{
	if ( err != 0 )
		dyld::halt(dyld::mkstringf("missing-symbol trace: %s (errno %d): %s", reason, err, path));
	dyld::halt(dyld::mkstringf("missing-symbol trace: %s: %s", reason, path));
}

// A directory above the log directory may be group or other writable only
// when it is root-owned and sticky, as /tmp is.
static void checkAncestor(int fd, const char* path)
{
	uint32_t uid, mode;
	if ( int err = linuxOwner(fd, &uid, &mode) )
		dirFail("cannot stat a parent of the log directory", path, err);
	if ( (mode & (S_IWGRP | S_IWOTH)) && !(uid == 0 && (mode & S_ISVTX)) )
		dirFail("a parent of the log directory is group or other writable", path, 0);
}

// Descends from fd through each component of rel without following symlinks,
// creating missing components with mode 0700 when create is set. Consumes fd.
static int walk(int fd, const char* rel, bool create, const char* path)
{
	const char* p = rel;
	while ( *p != '\0' ) {
		while ( *p == '/' )
			++p;
		if ( *p == '\0' )
			break;
		const char* end = p;
		while ( *end != '\0' && *end != '/' )
			++end;
		size_t len = end - p;
		if ( len > NAME_MAX )
			dirFail("log directory has a component longer than NAME_MAX", path, 0);
		char name[NAME_MAX + 1];
		memcpy(name, p, len);
		name[len] = '\0';
		if ( strcmp(name, ".") == 0 || strcmp(name, "..") == 0 )
			dirFail("log directory must not contain . or .. components", path, 0);

		checkAncestor(fd, path);
		int next = ::openat(fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		if ( next < 0 && errno == ENOENT && create ) {
			if ( ::mkdirat(fd, name, 0700) != 0 && errno != EEXIST )
				dirFail("cannot create the log directory", path, errno);
			next = ::openat(fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
		}
		if ( next < 0 )
			dirFail("cannot open the log directory without following symlinks", path, errno);
		::close(fd);
		fd = next;
		p = end;
	}
	return fd;
}

static void openLogDir(const char* base, const char* created)
{
	if ( base[0] != '/' )
		dirFail("log directory is not an absolute path", base, 0);
	int fd = ::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if ( fd < 0 )
		dirFail("cannot open /", base, errno);
	fd = walk(fd, base + 1, false, base);
	if ( created != NULL )
		fd = walk(fd, created, true, base);

	uint32_t uid, mode;
	if ( int err = linuxOwner(fd, &uid, &mode) )
		dirFail("cannot stat the log directory", base, err);
	if ( uid != linuxEuid() )
		dirFail("log directory is not owned by the current user", base, 0);
	if ( mode & (S_IWGRP | S_IWOTH) )
		dirFail("log directory is group or other writable", base, 0);
	sDirFd = fd;
	sDirOwner = uid;
}

void init(const char* envp[])
{
	const char* mode = _simple_getenv(envp, "DARLING_MISSING_SYMBOLS");
	if ( mode == NULL || mode[0] == '\0' )
		return;
	if ( strcmp(mode, "log") != 0 )
		dyld::halt("missing-symbol trace: DARLING_MISSING_SYMBOLS must be unset, empty or \"log\"");

	if ( const char* dir = _simple_getenv(envp, "DARLING_MISSING_SYMBOLS_LOG") ) {
		openLogDir(dir, NULL);
	}
	else {
		const char* home = _simple_getenv(envp, "HOME");
		if ( home == NULL || home[0] == '\0' )
			dyld::halt("missing-symbol trace: HOME is unset and DARLING_MISSING_SYMBOLS_LOG is not set");
		openLogDir(home, kDefaultLogSubdir);
	}
	gEnabled = true;
}

struct GlobalDyldLock
{
	const bool held;
	GlobalDyldLock() : held(dyld::gLibSystemHelpers != NULL)
	{
		if ( held )
			dyld::gLibSystemHelpers->acquireGlobalDyldLock();
	}
	~GlobalDyldLock()
	{
		if ( held )
			dyld::gLibSystemHelpers->releaseGlobalDyldLock();
	}
};

static void stop(const char* reason, int err)
{
	dyld::log("dyld: missing-symbol trace: %s (errno %d), tracing stopped\n", reason, err);
	sStopped = true;
}

static char* appendString(char* p, const char* s)
{
	while ( *s != '\0' )
		*p++ = *s++;
	return p;
}

static char* appendUInt(char* p, unsigned long long v)
{
	char digits[20];
	int n = 0;
	do {
		digits[n++] = '0' + (v % 10);
		v /= 10;
	} while ( v != 0 );
	while ( n > 0 )
		*p++ = digits[--n];
	return p;
}

static char* appendEscaped(char* p, const char* s)
{
	static const char hex[] = "0123456789abcdef";
	for ( const unsigned char* c = (const unsigned char*)s; *c != '\0'; ++c ) {
		if ( *c == '"' || *c == '\\' ) {
			*p++ = '\\';
			*p++ = *c;
		}
		else if ( *c >= 0x20 && *c < 0x7f ) {
			*p++ = *c;
		}
		else {
			p = appendString(p, "\\u00");
			*p++ = hex[*c >> 4];
			*p++ = hex[*c & 0xf];
		}
	}
	return p;
}

static bool fits(const char* s, size_t cap)
{
	for ( size_t i = 0; i < cap; ++i ) {
		if ( s[i] == '\0' )
			return true;
	}
	return false;
}

// <exe>-<pid>-<realtime ns>[-<n>].jsonl, exe reduced to [A-Za-z0-9._-]
// (anything else becomes '_'), at most MST_MAX_EXE bytes, not starting with '.'.
static void formatFileName(char* out, unsigned retry, unsigned long long ns)
{
	const char* exe = dyld::getExecutablePath();
	if ( exe == NULL )
		exe = "";
	if ( const char* slash = strrchr(exe, '/') )
		exe = slash + 1;
	char* p = out;
	for ( size_t i = 0; exe[i] != '\0' && i < MST_MAX_EXE; ++i ) {
		char c = exe[i];
		bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
		*p++ = ok && !(i == 0 && c == '.') ? c : '_';
	}
	if ( p == out )
		*p++ = '_';
	*p++ = '-';
	p = appendUInt(p, (unsigned long long)::getpid());
	*p++ = '-';
	p = appendUInt(p, ns);
	if ( retry != 0 ) {
		*p++ = '-';
		p = appendUInt(p, retry);
	}
	p = appendString(p, ".jsonl");
	*p = '\0';
}

static bool createLogFile()
{
	// gettimeofday reads CLOCK_REALTIME; dyld's static libc has no clock_gettime.
	struct timeval tv;
	if ( ::gettimeofday(&tv, NULL) != 0 ) {
		stop("cannot read the time for the log file name", errno);
		return false;
	}
	unsigned long long ns = (unsigned long long)tv.tv_sec * 1000000000ULL + (unsigned long long)tv.tv_usec * 1000ULL;

	char name[MST_MAX_EXE + 80];
	int fd = -1;
	for ( unsigned retry = 0; retry <= MST_NAME_RETRIES; ++retry ) {
		formatFileName(name, retry, ns);
		fd = ::openat(sDirFd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC | O_APPEND, 0600);
		if ( fd >= 0 || errno != EEXIST )
			break;
	}
	if ( fd < 0 ) {
		stop("cannot create the log file", errno);
		return false;
	}
	uint32_t uid, mode;
	if ( linuxOwner(fd, &uid, &mode) != 0 || uid != sDirOwner || !S_ISREG(mode) ) {
		::close(fd);
		::unlinkat(sDirFd, name, 0);
		stop("log file owner differs from the log directory owner", 0);
		return false;
	}
	sLogFd = fd;
	return true;
}

static void writeLine(const char* buf, size_t len)
{
	ssize_t n = ::write(sLogFd, buf, len);
	if ( n != (ssize_t)len ) {
		stop("write to the log file failed", n < 0 ? errno : 0);
		return;
	}
	sLogBytes += len;
}

static void writeFinal()
{
	writeLine(kFinal, sizeof(kFinal) - 1);
	sStopped = true;
}

static size_t formatRecord(const char* symbol, const char* referencedFrom, const char* expectedIn)
{
	bool libFits = fits(expectedIn, MST_MAX_PATH);
	bool fromFits = fits(referencedFrom, MST_MAX_PATH);
	bool complete = fits(symbol, MST_MAX_NAME) && libFits && fromFits;
	char* p = sRecord;
	p = appendString(p, complete ? "{\"v\":1,\"kind\":\"missing\"" : "{\"v\":1,\"kind\":\"truncated\"");
	if ( complete ) {
		p = appendString(p, ",\"sym\":\"");
		p = appendEscaped(p, symbol);
		*p++ = '"';
	}
	if ( libFits ) {
		p = appendString(p, ",\"lib\":\"");
		p = appendEscaped(p, expectedIn);
		*p++ = '"';
	}
	if ( fromFits ) {
		p = appendString(p, ",\"from\":\"");
		p = appendEscaped(p, referencedFrom);
		*p++ = '"';
	}
	p = appendString(p, ",\"arch\":\"");
	p = appendString(p, kArch);
	p = appendString(p, "\"}\n");
	return p - sRecord;
}

// Writes one "missing" record. The caller holds the global dyld lock.
static void writeMissingRecord(const char* symbol, const char* referencedFrom, const char* expectedIn)
{
	if ( sStopped )
		return;
	if ( sLogFd < 0 && !createLogFile() )
		return;
	if ( sRecords >= MST_MAX_RECORDS ) {
		writeFinal();
		return;
	}
	size_t len = formatRecord(symbol, referencedFrom, expectedIn);
	// Keep room for the final record so the file never passes MST_MAX_LOG.
	if ( sLogBytes + len > MST_MAX_LOG - MST_TERMINAL_RESERVE ) {
		writeFinal();
		return;
	}
	writeLine(sRecord, len);
	++sRecords;
}

void recordMissing(const char* symbol, const char* referencedFrom, const char* expectedIn)
{
	GlobalDyldLock lock;
	writeMissingRecord(symbol, referencedFrom, expectedIn);
}

// Writes one fixed "closed kind" record (scan_skipped, scan_budget). The caller holds the lock.
static void writeClosedRecord(const char* line, size_t len, bool stopAfter)
{
	if ( sStopped )
		return;
	if ( sLogFd < 0 && !createLogFile() )
		return;
	if ( !stopAfter && sRecords >= MST_MAX_RECORDS ) {
		writeFinal();
		return;
	}
	if ( sLogBytes + len > MST_MAX_LOG ) {
		sStopped = true;
		return;
	}
	writeLine(line, len);
	++sRecords;
	if ( stopAfter )
		sStopped = true;
}

static uint64_t fnv1a(const char* a, const char* b)
{
	uint64_t h = 1469598103934665603ULL;
	for ( const unsigned char* p = (const unsigned char*)a; *p != '\0'; ++p ) {
		noteScanVisit();
		h ^= *p;
		h *= 1099511628211ULL;
	}
	h ^= 0;
	h *= 1099511628211ULL;
	for ( const unsigned char* p = (const unsigned char*)b; *p != '\0'; ++p ) {
		noteScanVisit();
		h ^= *p;
		h *= 1099511628211ULL;
	}
	return h;
}

// Adds name\0lib to the per-scan dedupe table; returns true when it was already present.
static bool dedupeSeenAdd(const char* name, const char* lib)
{
	if ( lib == NULL )
		lib = "";
	if ( !fits(name, MST_MAX_NAME) || !fits(lib, MST_MAX_PATH) )
		return false;
	uint64_t h = fnv1a(name, lib);
	size_t i = (size_t)h & (MST_DEDUPE_SLOTS - 1);
	for ( size_t probes = 0; probes < MST_DEDUPE_SLOTS; ++probes ) {
		noteScanVisit();
		if ( !sDedupe[i].used ) {
			sDedupe[i].used = true;
			sDedupe[i].hash = h;
			return false;
		}
		if ( sDedupe[i].hash == h )
			return true;
		i = (i + 1) & (MST_DEDUPE_SLOTS - 1);
	}
	return false;
}

// An over-cap initial trigger is written as a truncated record but never enters the dedupe table,
// so the scan would rediscover and write it again. ctx is the borrowed {symbol, expectedIn} of the
// trigger; only those two fields are compared, never referencedFrom.
static bool sameBytes(const char* a, const char* b)
{
	for ( ; ; ++a, ++b ) {
		noteScanVisit();
		if ( *a != *b )
			return false;
		if ( *a == '\0' )
			return true;
	}
}

static bool isInitialTrigger(const void* ctx, const char* name, const char* lib)
{
	if ( ctx == NULL )
		return false;
	const char* const* trigger = (const char* const*)ctx;
	return sameBytes(trigger[0], name) && sameBytes(trigger[1], lib);
}

static void reportImport(void* ctx, const char* symbolName, const char* expectedIn, const char* referencedFrom)
{
	if ( sStopped )
		return;
	if ( isInitialTrigger(ctx, symbolName, expectedIn) )
		return;
	if ( dedupeSeenAdd(symbolName, expectedIn) )
		return;
	writeMissingRecord(symbolName, referencedFrom, expectedIn);
}

static void scanBudgetExceeded()
{
	gScanBudgetHit = true;
	throw "missing-symbol trace: scan budget exceeded";
}

void noteScanVisit()
{
	if ( gScanActive && ++sScanVisits > MST_MAX_VISITS )
		scanBudgetExceeded();
}

bool scanNameInPool(const char* name, size_t available)
{
	for ( size_t i = 0; i < available; ++i ) {
		noteScanVisit();
		if ( name[i] == '\0' )
			return true;
	}
	return false;
}

void beginScanImport()
{
	if ( ++sScanImports > MST_MAX_IMPORTS )
		scanBudgetExceeded();
	++sScanLookupGeneration;
}

bool scanControlFailure()
{
	return gScanActive && (gScanBudgetHit || sScanUnsupported);
}

bool scanLookupSeen(const ImageLoader* image, const char* name, bool searchReExports)
{
	noteScanVisit();
	uint64_t hash = (uintptr_t)image ^ (searchReExports ? 1 : 0);
	size_t length = 0;
	for ( ; ; ++length ) {
		noteScanVisit();
		if ( name[length] == '\0' )
			break;
		hash = (hash ^ (unsigned char)name[length]) * 1099511628211ULL;
	}
	size_t index = (size_t)hash & (MST_LOOKUP_SLOTS - 1);
	for ( size_t probe = 0; probe < MST_LOOKUP_SLOTS; ++probe ) {
		noteScanVisit();
		ScanLookupSlot& slot = sScanLookups[index];
		if ( slot.generation != sScanLookupGeneration ) {
			slot = { image, name, sScanLookupGeneration, searchReExports };
			return false;
		}
		if ( slot.image == image && slot.searchReExports == searchReExports ) {
			size_t i = 0;
			for ( ; i <= length; ++i ) {
				noteScanVisit();
				if ( slot.name[i] != name[i] )
					break;
			}
			if ( i > length )
				return true;
		}
		index = (index + 1) & (MST_LOOKUP_SLOTS - 1);
	}
	scanBudgetExceeded();
	return false;
}

void unsupportedScan()
{
	sScanUnsupported = true;
	throw "missing-symbol trace: accelerated cache scan unsupported";
}

class ActiveScan {
public:
	ActiveScan()
	{
		memset(sScanLookups, 0, sizeof(sScanLookups));
		sScanLookupGeneration = 0;
		sScanVisits = 0;
		sScanImports = 0;
		gScanBudgetHit = false;
		sScanUnsupported = false;
		gScanActive = true;
	}
	~ActiveScan()
	{
		gScanActive = false;
		sScanLookupGeneration = 0;
	}
};

// The first-miss scan (PLAN 2.4). The caller holds the global dyld lock; it is released when
// recordAndScan returns, before the caller's throwSymbolNotFound.
static void runScan(const char* triggerSym, const char* triggerLib)
{
	if ( !dyld::gLinkContext.strictMachORequired ) {
		dyld::log("dyld: missing-symbol trace: image scan skipped, the main executable does not require strict Mach-O loading (built for an SDK before macOS 10.15)\n");
		writeClosedRecord(kScanSkipped, sizeof(kScanSkipped) - 1, false);
		return;
	}
	bool skipped = false;
	{
		ActiveScan active;
		try {
			const char* const trigger[2] = { triggerSym, triggerLib };
			memset(sDedupe, 0, sizeof(sDedupe));
			dedupeSeenAdd(triggerSym, triggerLib);
			uint32_t count = dyld::getImageCount();
			for ( uint32_t i = 0; i < count && !sStopped; ++i ) {
				noteScanVisit();
				ImageLoader* image = dyld::getIndexedImage(i);
				if ( image == NULL )
					continue;
				if ( image->getState() < dyld_image_state_rebased )
					continue;
				try {
					if ( !image->mstScanImports(dyld::gLinkContext, &reportImport, (void*)trigger) )
						skipped = true;
				}
				catch ( const char* message ) {
					if ( gScanBudgetHit || sScanUnsupported )
						throw;
					free((void*)message);
					skipped = true;
				}
			}
		}
		catch ( const char* ) {
			skipped = true;
		}
	}
	if ( gScanBudgetHit ) {
		dyld::log("dyld: missing-symbol trace: scan work budget exhausted, the trace is incomplete\n");
		writeClosedRecord(kScanBudget, sizeof(kScanBudget) - 1, true);
	}
	else if ( skipped ) {
		dyld::log("dyld: missing-symbol trace: unsupported or malformed image scan skipped, the trace is incomplete\n");
		writeClosedRecord(kScanSkipped, sizeof(kScanSkipped) - 1, false);
	}
}

void recordAndScan(const char* symbol, const char* referencedFrom, const char* expectedIn)
{
	GlobalDyldLock lock;
	writeMissingRecord(symbol, referencedFrom, expectedIn);
	if ( !sScanned && !sStopped ) {
		sScanned = true;
		runScan(symbol, expectedIn);
	}
}

} // namespace mst
