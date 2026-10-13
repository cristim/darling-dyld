/*
 * Missing-symbol tracing for Darling: settings and log directory.
 */

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <_simple.h>

#include "dyld2.h"
#include "MissingSymbolTrace.h"

namespace mst {

bool gEnabled = false;

static const char kDefaultLogSubdir[] = "Library/Logs/Darling/MissingSymbols";

static int   sDirFd = -1;
static uint32_t sDirOwner;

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

} // namespace mst
