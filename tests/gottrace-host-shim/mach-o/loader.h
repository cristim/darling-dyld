// Just enough of <mach-o/loader.h> for tests/dyld-got-trace-host.cpp on a Linux host (the real header comes with the Darling SDK).
#pragma once
#include <stdint.h>
#define MH_MAGIC_64 0xfeedfacf
#define LC_SEGMENT_64 0x19
#define SECTION_TYPE 0x000000ff
#define S_ZEROFILL 0x1
#define S_GB_ZEROFILL 0xc
#define S_THREAD_LOCAL_ZEROFILL 0x12
#define S_ATTR_PURE_INSTRUCTIONS 0x80000000
#define S_ATTR_SOME_INSTRUCTIONS 0x00000400
#define VM_PROT_EXECUTE 4
struct mach_header { uint32_t magic; int32_t cputype; int32_t cpusubtype; uint32_t filetype; uint32_t ncmds; uint32_t sizeofcmds; uint32_t flags; };
struct mach_header_64 { uint32_t magic; int32_t cputype; int32_t cpusubtype; uint32_t filetype; uint32_t ncmds; uint32_t sizeofcmds; uint32_t flags; uint32_t reserved; };
struct load_command { uint32_t cmd; uint32_t cmdsize; };
struct segment_command_64 { uint32_t cmd; uint32_t cmdsize; char segname[16]; uint64_t vmaddr; uint64_t vmsize; uint64_t fileoff; uint64_t filesize; int32_t maxprot; int32_t initprot; uint32_t nsects; uint32_t flags; };
struct section_64 { char sectname[16]; char segname[16]; uint64_t addr; uint64_t size; uint32_t offset; uint32_t align; uint32_t reloff; uint32_t nreloc; uint32_t flags; uint32_t reserved1; uint32_t reserved2; uint32_t reserved3; };
