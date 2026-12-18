// Dependency-free helpers for validating and rebasing a split dyld shared cache (slide info v5).
// Host-testable with synthetic data: see tests/split-cache-rebase.cpp.

#ifndef __DYLD_CACHE_SPLIT__
#define __DYLD_CACHE_SPLIT__

#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#include "dyld_cache_format.h"
#include "dyld_cache_ranges.h"

// The largest slide info table a cache file may ask us to read into memory.
static const uint64_t kDyldSplitMaxSlideInfo = 64ULL * 1024 * 1024;

// One mapping of a split cache and the index of the file (0 = main file) that holds it.
struct dyld_split_mapping {
    dyld_cache_mapping_and_slide_info   info;
    uint32_t                            file;
};

// VM_PROT_READ=1, WRITE=2, EXECUTE=4: non-empty, nothing else, and never writable and executable at once.
static inline bool dyld_split_protection_is_valid(uint32_t prot)
{
    return prot != 0 && (prot & ~7u) == 0 && !((prot & 2) && (prot & 4));
}

// Why mapping m of a file of fileLength bytes cannot be used in a region [regionStart, +regionSize), or null when
// it can. earlier[0..earlierCount) are the mappings already accepted, of any file: no two may overlap.
static inline const char* dyld_split_mapping_error(const dyld_cache_mapping_and_slide_info& m, uint64_t fileLength,
                                                   uint64_t regionStart, uint64_t regionSize, uint64_t pageSize,
                                                   const dyld_split_mapping* earlier, uint32_t earlierCount)
{
    if ( m.size == 0 || pageSize == 0 || (m.size % pageSize) != 0 || (m.address % pageSize) != 0 || (m.fileOffset % pageSize) != 0 )
        return "split cache mapping is empty or misaligned";
    if ( !dyld_cache_range_contains(regionStart, regionSize, m.address, m.size) )
        return "split cache mapping lies outside the shared region";
    if ( !dyld_cache_range_contains(0, fileLength, m.fileOffset, m.size) )
        return "split cache mapping lies outside its file";
    if ( m.slideInfoFileSize != 0
      && (!dyld_cache_range_contains(0, fileLength, m.slideInfoFileOffset, m.slideInfoFileSize) || m.slideInfoFileSize > kDyldSplitMaxSlideInfo) )
        return "split cache slide info lies outside its file";
    if ( !dyld_split_protection_is_valid(m.maxProt) || !dyld_split_protection_is_valid(m.initProt)
      || (m.initProt & ~m.maxProt) != 0 || (m.slideInfoFileSize != 0 && (m.maxProt & 4) != 0) )
        return "split cache mapping protections are invalid";
    for (uint32_t i = 0; i != earlierCount; ++i) {
        if ( earlier[i].info.address < m.address + m.size && m.address < earlier[i].info.address + earlier[i].info.size )
            return "split cache mappings overlap";
    }
    return nullptr;
}

// What dyld_split_rebase_v5() did.
struct dyld_split_rebase_stats {
    uint64_t    pagesWithChains;
    uint64_t    plainRebased;
    uint64_t    authSigned;         // authenticated entries, turned into signed pointers
    uint64_t    authLeftAlone;      // authenticated entries, still in their on-disk form
};

// Signs one authenticated entry: target is the pointer to sign, location the real address of the slot it goes in
// (the address a signature with address diversity is bound to), key is 0 for IA and 2 for DA (the numbering of
// Arm64e::signPointer; the v5 key field is one bit, so IB and DB never occur). Returns null and sets *result, or says why it cannot. It must only execute the signing
// instruction: no key may be set, reset or disabled.
typedef const char* (*dyld_split_sign_fn)(void* context, uint64_t target, void* location, bool addrDiv,
                                          uint16_t diversity, uint8_t key, uint64_t* result);

struct dyld_split_signer {
    dyld_split_sign_fn  sign;
    void*               context;
};

// Why the AT_HWCAP of an auxiliary vector (entryCount {type, value} pairs of uint64_t) shows no pointer authentication
// on an arm64 host (HWCAP_PACA), or null when it does. The PAC instructions are undefined on a CPU without it and
// would raise SIGILL in the middle of the walk.
static inline const char* dyld_split_auxv_pointer_auth_error(const uint64_t* entries, uint64_t entryCount)
{
    static const uint64_t kAtNull = 0;
    static const uint64_t kAtHwcap = 16;
    static const uint64_t kHwcapPaca = 1ULL << 30;
    for (uint64_t i = 0; i != entryCount; ++i) {
        if ( entries[2 * i] == kAtNull )
            break;
        if ( entries[2 * i] == kAtHwcap )
            return ((entries[2 * i + 1] & kHwcapPaca) != 0) ? nullptr
                 : "split cache has authenticated pointers but the host has no pointer authentication (HWCAP_PACA is not set)";
    }
    return "split cache has authenticated pointers but the host auxiliary vector has no AT_HWCAP";
}

// The pointer a plain entry becomes. It must lie in the region; the address one past the region's last byte counts
// (an end-of-array pointer), anything beyond does not.
static inline bool dyld_split_slide_target(const dyld_cache_slide_info5& header, uint64_t runtimeOffset,
                                           uint64_t regionStart, uint64_t regionSize, uint64_t* target, const char** error)
{
    if ( header.value_add > UINT64_MAX - runtimeOffset ) {
        *error = "split cache slide info target overflows";
        return false;
    }
    *target = header.value_add + runtimeOffset;
    if ( !dyld_cache_range_contains(regionStart, regionSize, *target, 0) ) {
        *error = "split cache slide info target lies outside the cache region";
        return false;
    }
    return true;
}

// Called once per slot, plain or authenticated (also when a null signer leaves it alone): slotOffsetInMapping is the
// slot's byte offset in the mapping, target is value_add + runtimeOffset (slide 0).
typedef void (*dyld_split_slot_fn)(void* context, uint64_t slotOffsetInMapping, uint64_t target);

// Checks the header of a v5 slide info table against a mapping of mappingSize bytes and copies it to *header.
static inline const char* dyld_split_validate_v5(uint64_t mappingSize, const uint8_t* slideInfo, uint64_t slideInfoSize,
                                                 dyld_cache_slide_info5* header)
{
    if ( slideInfoSize < sizeof(dyld_cache_slide_info5) )
        return "split cache slide info is truncated";
    memcpy(header, slideInfo, sizeof(*header));
    if ( header->version != 5 )
        return "split cache slide info has an unknown version";
    const uint64_t pageSize = header->page_size;
    if ( pageSize < sizeof(uint64_t) || (pageSize & (pageSize - 1)) != 0 || pageSize > UINT16_MAX + 1ULL )
        return "split cache slide info has an invalid page size";
    if ( header->page_starts_count > (slideInfoSize - sizeof(*header)) / sizeof(uint16_t) )
        return "split cache slide info page_starts exceed the slide info";
    if ( header->page_starts_count > mappingSize / pageSize )
        return "split cache slide info covers more pages than its mapping";
    return nullptr;
}

// Rebases the chain of one page (index page < header.page_starts_count) of a table that dyld_split_validate_v5
// accepted for this mapping (header and slideInfo must come from that call, slideInfo must stay alive), with the
// semantics of dyld_split_rebase_v5 below. onSlot, when set, sees every slot as it is rebased.
static inline const char* dyld_split_rebase_v5_page(uint8_t* mappingContent, const dyld_cache_slide_info5& header,
                                                    uint32_t page, uint64_t regionStart, uint64_t regionSize,
                                                    const uint8_t* slideInfo, const dyld_split_signer* signer,
                                                    dyld_split_slot_fn onSlot, void* onSlotContext,
                                                    dyld_split_rebase_stats* stats)
{
    if ( page >= header.page_starts_count )
        return "split cache slide info page index is out of range";
    const uint64_t pageSize = header.page_size;
    uint16_t start;
    memcpy(&start, slideInfo + offsetof(dyld_cache_slide_info5, page_starts) + page * sizeof(uint16_t), sizeof(start));
    if ( start == DYLD_CACHE_SLIDE_V5_PAGE_ATTR_NO_REBASE )
        return nullptr;
    if ( (start & 7) != 0 )
        return "split cache slide info chain start is misaligned";
    if ( start > pageSize - sizeof(uint64_t) )
        return "split cache slide info chain starts outside its page";
    uint8_t* pageContent = mappingContent + (uint64_t)page * pageSize;
    uint64_t offset = start;
    for (;;) {
        uint64_t raw;
        memcpy(&raw, pageContent + offset, sizeof(raw));
        dyld_cache_slide_pointer5 pointer;
        pointer.raw = raw;
        if ( pointer.auth.auth && signer == nullptr ) {
            if ( onSlot != nullptr ) {
                uint64_t target;
                const char* error = nullptr;
                if ( !dyld_split_slide_target(header, pointer.auth.runtimeOffset, regionStart, regionSize, &target, &error) )
                    return error;
                onSlot(onSlotContext, (uint64_t)page * pageSize + offset, target);
            }
            ++stats->authLeftAlone;
        }
        else if ( pointer.auth.auth ) {
            uint64_t target;
            const char* error = nullptr;
            if ( !dyld_split_slide_target(header, pointer.auth.runtimeOffset, regionStart, regionSize, &target, &error) )
                return error;
            if ( onSlot != nullptr )
                onSlot(onSlotContext, (uint64_t)page * pageSize + offset, target);
            if ( (error = signer->sign(signer->context, target, pageContent + offset, pointer.auth.addrDiv != 0,
                                       (uint16_t)pointer.auth.diversity, pointer.auth.keyIsData ? 2 : 0, &raw)) != nullptr )
                return error;
            memcpy(pageContent + offset, &raw, sizeof(raw));
            ++stats->authSigned;
        }
        else {
            uint64_t target;
            const char* error = nullptr;
            if ( !dyld_split_slide_target(header, pointer.regular.runtimeOffset, regionStart, regionSize, &target, &error) )
                return error;
            if ( onSlot != nullptr )
                onSlot(onSlotContext, (uint64_t)page * pageSize + offset, target);
            raw = target | ((uint64_t)pointer.regular.high8 << 56);
            memcpy(pageContent + offset, &raw, sizeof(raw));
            ++stats->plainRebased;
        }
        const uint64_t strides = pointer.regular.next;
        if ( strides == 0 )
            break;
        if ( strides * sizeof(uint64_t) > (pageSize - sizeof(uint64_t)) - offset )
            return "split cache slide info chain leaves its page";
        offset += strides * sizeof(uint64_t);
    }
    ++stats->pagesWithChains;
    return nullptr;
}

// Rebases the v5 entries of one mapping in place at its preferred address (slide 0), which is also the address of
// every slot; the caller guarantees mappingContent is that address when signer is used (mapSplitCachePrivate maps
// MAP_FIXED at the preferred address and refuses any other). Plain entries become pointers.
// Authenticated entries are signed by signer (target = value_add + runtimeOffset, key IA or DA by keyIsData,
// modifier = diversity, with the slot address blended in when addrDiv is set); with a null signer they are left in
// their on-disk form and counted. Any structural error aborts before writing outside the page a chain started in.
static inline const char* dyld_split_rebase_v5(uint8_t* mappingContent, uint64_t mappingSize, uint64_t regionStart,
                                               uint64_t regionSize, const uint8_t* slideInfo, uint64_t slideInfoSize,
                                               const dyld_split_signer* signer, dyld_split_rebase_stats* stats)
{
    dyld_cache_slide_info5 header;
    if ( const char* error = dyld_split_validate_v5(mappingSize, slideInfo, slideInfoSize, &header) )
        return error;
    for (uint32_t page = 0; page != header.page_starts_count; ++page) {
        if ( const char* error = dyld_split_rebase_v5_page(mappingContent, header, page, regionStart, regionSize, slideInfo,
                                                           signer, nullptr, nullptr, stats) )
            return error;
    }
    return nullptr;
}

// ---- page ranges, image headers, ownership and closure helpers for processing a split cache lazily

// The slide-info pages [*first, *end) that the segment [segAddress, +segSize) covers in the mapping
// [mapAddress, +mapSize); a segment of size 0 covers none (*first == *end).
static inline const char* dyld_split_segment_pages(uint64_t segAddress, uint64_t segSize, uint64_t mapAddress,
                                                   uint64_t mapSize, uint64_t pageSize, uint64_t* first, uint64_t* end)
{
    if ( pageSize == 0 || !dyld_cache_range_contains(mapAddress, mapSize, segAddress, segSize) )
        return "split cache segment lies outside its mapping";
    const uint64_t offset = segAddress - mapAddress;
    *first = offset / pageSize;
    *end = (segSize == 0) ? *first : (offset + segSize - 1) / pageSize + 1;
    return nullptr;
}

// segname is the 16-byte field of the command and not necessarily NUL-terminated.
typedef void (*dyld_split_segment_fn)(void* context, const char* segname, uint64_t vmAddress, uint64_t vmSize,
                                      uint32_t maxprot, uint32_t initprot);

// Calls onSegment for each LC_SEGMENT_64 of the 64-bit Mach-O header at header, of which readable bytes may be read.
// The whole header is validated first, so onSegment is never called for a header that returns an error.
static inline const char* dyld_split_for_each_segment(const uint8_t* header, uint64_t readable, dyld_split_segment_fn onSegment, void* context)
{
    static const uint32_t kMagic64 = 0xFEEDFACF, kSegment64 = 0x19;
    static const uint64_t kHeaderSize = 32, kSegmentSize = 72;
    uint32_t magic, sizeofcmds;
    if ( readable < kHeaderSize )
        return "split cache image header is truncated";
    memcpy(&magic, header, sizeof(magic));
    memcpy(&sizeofcmds, header + 20, sizeof(sizeofcmds));
    if ( magic != kMagic64 )
        return "split cache image header has a bad magic";
    if ( sizeofcmds > readable - kHeaderSize )
        return "split cache image load commands exceed the readable bytes";
    for (int emit = 0; emit != 2; ++emit) {
        for (uint64_t offset = 0; offset != sizeofcmds; ) {
            uint32_t cmd, cmdsize;
            if ( sizeofcmds - offset < 8 )
                return "split cache image load command is truncated";
            const uint8_t* c = header + kHeaderSize + offset;
            memcpy(&cmd, c, sizeof(cmd));
            memcpy(&cmdsize, c + 4, sizeof(cmdsize));
            if ( cmdsize < 8 || (cmdsize & 7) != 0 || cmdsize > sizeofcmds - offset )
                return "split cache image load command has an invalid size";
            if ( cmd == kSegment64 ) {
                uint64_t vmAddress, vmSize;
                uint32_t maxprot, initprot;
                if ( cmdsize < kSegmentSize )
                    return "split cache image segment command is too small";
                memcpy(&vmAddress, c + 24, sizeof(vmAddress));
                memcpy(&vmSize, c + 32, sizeof(vmSize));
                memcpy(&maxprot, c + 56, sizeof(maxprot));
                memcpy(&initprot, c + 60, sizeof(initprot));
                if ( vmSize > UINT64_MAX - vmAddress )
                    return "split cache image segment overflows";
                if ( emit )
                    onSegment(context, (const char*)c + 8, vmAddress, vmSize, maxprot, initprot);
            }
            offset += cmdsize;
        }
    }
    return nullptr;
}

// A bit set over caller-provided words; bits >= bitCount are refused.
static inline bool dyld_split_bit_set(uint64_t* words, uint64_t bitCount, uint64_t bit)
{
    if ( bit >= bitCount )
        return false;
    words[bit / 64] |= 1ULL << (bit % 64);
    return true;
}
static inline bool dyld_split_bit_test(const uint64_t* words, uint64_t bitCount, uint64_t bit)
{
    return bit < bitCount && (words[bit / 64] >> (bit % 64) & 1) != 0;
}

// The cache range [start, end) of one image, in a table sorted by start with no overlaps.
struct dyld_split_image_range {
    uint64_t    start;
    uint64_t    end;
    uint32_t    image;
};

static inline bool dyld_split_find_owner(const dyld_split_image_range* ranges, uint64_t count, uint64_t target, uint32_t* image)
{
    uint64_t lo = 0, hi = count;                        // the last range with start <= target
    while ( lo < hi ) {
        const uint64_t mid = lo + (hi - lo) / 2;
        if ( ranges[mid].start <= target )
            lo = mid + 1;
        else
            hi = mid;
    }
    if ( lo == 0 || target >= ranges[lo - 1].end )
        return false;
    *image = ranges[lo - 1].image;
    return true;
}

typedef void (*dyld_split_edge_fn)(void* edgeContext, uint32_t toImage);
// Processes the unprocessed pages of image and reports through edge the target image of every slot it processes,
// whichever image owns the slot (pages can be shared). Returns an error string or null.
typedef const char* (*dyld_split_process_fn)(void* context, uint32_t image, dyld_split_edge_fn edge, void* edgeContext);

struct dyld_split_walk {
    uint32_t*   stack;
    uint32_t    depth;
    uint64_t*   visited;
    uint32_t    imageCount;
    bool        bad;
};

static inline void dyld_split_walk_edge(void* edgeContext, uint32_t to)
{
    dyld_split_walk* w = (dyld_split_walk*)edgeContext;
    if ( to >= w->imageCount ) {
        w->bad = true;
        return;
    }
    if ( dyld_split_bit_test(w->visited, w->imageCount, to) )
        return;
    dyld_split_bit_set(w->visited, w->imageCount, to);
    w->stack[w->depth++] = to;
}

// Processes start and every image reachable from it that visited does not have yet, once each. A visited bit means
// "enqueued". An error leaves the lazy state unrecoverable (pages already processed never report their edges again),
// so the caller must halt. imageCount bits in visited; stack must hold imageCount entries.
static inline const char* dyld_split_visit_closure(uint32_t start, uint32_t imageCount, uint64_t* visited, uint32_t* stack,
                                                   dyld_split_process_fn process, void* context)
{
    dyld_split_walk w = { stack, 0, visited, imageCount, false };
    dyld_split_walk_edge(&w, start);
    while ( w.depth != 0 && !w.bad ) {
        const uint32_t image = w.stack[--w.depth];
        if ( const char* error = process(context, image, dyld_split_walk_edge, &w) )
            return error;
    }
    return w.bad ? "split cache image reference is out of range" : nullptr;
}

#endif // __DYLD_CACHE_SPLIT__
