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

static const char kDefaultLogSubdir[] = "Library/Logs/Darling/MissingSymbols";

// A name or path at or above its cap is never cut: the record becomes "truncated".
static const size_t MST_MAX_RECORDS = 4096;
static const size_t MST_MAX_NAME    = 4096;
static const size_t MST_MAX_PATH    = 1024;
static const size_t MST_MAX_LOG     = 16 * 1024 * 1024;
static const size_t MST_MAX_RECORD  = 6 * (MST_MAX_NAME + MST_MAX_PATH + MST_MAX_PATH) + 64;
static const size_t MST_MAX_EXE     = 64;
static const unsigned MST_NAME_RETRIES = 16;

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
static_assert(6 * ((MST_MAX_NAME - 1) + 2 * (MST_MAX_PATH - 1)) + (sizeof(kFraming) - 1) + (sizeof(kArch) - 1) <= MST_MAX_RECORD,
              "record buffer too small for the longest escaped record");

static int    sDirFd = -1;
static uint32_t sDirOwner;
static int    sLogFd = -1;
static bool   sStopped;
static size_t sLogBytes;
static size_t sRecords;
static char   sRecord[MST_MAX_RECORD];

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

void recordMissing(const char* symbol, const char* referencedFrom, const char* expectedIn)
{
	GlobalDyldLock lock;
	if ( sStopped )
		return;
	if ( sLogFd < 0 && !createLogFile() )
		return;
	if ( sRecords == MST_MAX_RECORDS ) {
		writeFinal();
		return;
	}
	size_t len = formatRecord(symbol, referencedFrom, expectedIn);
	// Keep room for the final record so the file never passes MST_MAX_LOG.
	if ( sLogBytes + len > MST_MAX_LOG - (sizeof(kFinal) - 1) ) {
		writeFinal();
		return;
	}
	writeLine(sRecord, len);
	++sRecords;
}

} // namespace mst
