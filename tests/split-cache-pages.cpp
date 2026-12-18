/*
 * Host test (runs anywhere): the pure helpers of dyld_cache_split.h that lazy processing of a split cache builds on:
 * segment page ranges, a bounds-checked LC_SEGMENT_64 walker, a page bitmap, owner lookup and the image-level closure.
 * Synthetic data only. c++ -O2 -std=c++17 -I dyld3/shared-cache tests/split-cache-pages.cpp -o t && ./t
 */
#include <stdio.h>
#include <string.h>
#include <vector>
#include "dyld_cache_split.h"

static int failures;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); failures++; } } while (0)
#define CHECK_ERROR(call, text) do { const char* e_ = (call); if (e_ == nullptr || strcmp(e_, text) != 0) { printf("FAIL line %d: expected \"%s\", got \"%s\"\n", __LINE__, text, e_ ? e_ : "(no error)"); failures++; } } while (0)

static const uint64_t kMap = 0x180000000ULL, kMapSize = 0x10000, kPage = 0x4000;

static const char* pages(uint64_t addr, uint64_t size, uint64_t* first, uint64_t* end)
{
    return dyld_split_segment_pages(addr, size, kMap, kMapSize, kPage, first, end);
}

// a header with the given load commands: each is {cmd, cmdsize, vmaddr, vmsize}
struct Cmd { uint32_t cmd, cmdsize; uint64_t vmaddr, vmsize; char segname[16] = {}; uint32_t maxprot = 0, initprot = 0; };
static std::vector<uint8_t> header(const std::vector<Cmd>& cmds, uint32_t sizeofcmds, uint32_t magic = 0xFEEDFACF)
{
    std::vector<uint8_t> out(32 + 72 * cmds.size(), 0);
    memcpy(out.data(), &magic, 4);
    memcpy(out.data() + 20, &sizeofcmds, 4);
    for (size_t i = 0; i != cmds.size(); ++i) {
        uint8_t* c = out.data() + 32 + 72 * i;
        memcpy(c, &cmds[i].cmd, 4);
        memcpy(c + 4, &cmds[i].cmdsize, 4);
        memcpy(c + 24, &cmds[i].vmaddr, 8);
        memcpy(c + 32, &cmds[i].vmsize, 8);
        memcpy(c + 8, cmds[i].segname, 16);
        memcpy(c + 56, &cmds[i].maxprot, 4);
        memcpy(c + 60, &cmds[i].initprot, 4);
    }
    return out;
}
struct Seg { char name[16]; uint64_t addr, size; uint32_t maxprot, initprot; };
struct Segs { std::vector<Seg> v; };
static const char* walk(const std::vector<uint8_t>& h, Segs* s, uint64_t readable = ~0ULL)
{
    s->v.clear();
    return dyld_split_for_each_segment(h.data(), readable > h.size() ? h.size() : readable,
        [](void* c, const char* name, uint64_t a, uint64_t n, uint32_t maxprot, uint32_t initprot) {
            Seg seg; memcpy(seg.name, name, 16); seg.addr = a; seg.size = n; seg.maxprot = maxprot; seg.initprot = initprot;
            ((Segs*)c)->v.push_back(seg);
        }, s);
}

// the cache model of the closure test: image ranges, 0x4000-byte pages (page 2 is shared by images 1 and 2) and pointer
// slots, each {slot offset, target offset}
static const dyld_split_image_range kRanges[] = { { 0, 0x4000, 0 }, { 0x4000, 0xA000, 1 }, { 0xA000, 0x10000, 2 }, { 0x10000, 0x14000, 3 } };
static const uint64_t kSlots[][2] = { { 0x10, 0x7FF0 }, { 0x8008, 0xC100 }, { 0xA200, 0x4000 }, { 0x10010, 0x20 } };
struct Model { bool done[5]; std::vector<uint32_t> order; int failImage; };
static const char* process(void* ctx, uint32_t image, dyld_split_edge_fn edge, void* edgeContext)
{
    Model* m = (Model*)ctx;
    m->order.push_back(image);
    uint64_t first = 0, end = 0;
    dyld_split_segment_pages(kRanges[image].start, kRanges[image].end - kRanges[image].start, 0, 0x14000, kPage, &first, &end);
    for (uint64_t page = first; page != end; ++page) {
        if ( m->done[page] )
            continue;
        m->done[page] = true;
        for (const auto& slot : kSlots) {
            uint32_t to;
            if ( slot[0] / kPage == page && dyld_split_find_owner(kRanges, 4, slot[1], &to) )
                edge(edgeContext, to);
        }
    }
    return (int)image == m->failImage ? "split cache test failure" : nullptr;
}
static const char* closure(uint32_t start, Model* m, uint64_t* visited, uint32_t count = 4)
{
    uint32_t stack[4];
    m->order.clear();
    return dyld_split_visit_closure(start, count, visited, stack, process, m);
}

int main()
{
    uint64_t first, end;
    // ---- page ranges
    CHECK(pages(kMap, kPage, &first, &end) == nullptr && first == 0 && end == 1);                       // exactly one page
    CHECK(pages(kMap + kPage, 2 * kPage, &first, &end) == nullptr && first == 1 && end == 3);
    CHECK(pages(kMap + kPage + 8, kPage, &first, &end) == nullptr && first == 1 && end == 3);           // crosses into the next page
    CHECK(pages(kMap + kPage - 8, 8, &first, &end) == nullptr && first == 0 && end == 1);               // the last byte of page 0
    CHECK(pages(kMap + kMapSize - 1, 1, &first, &end) == nullptr && first == 3 && end == 4);            // the last byte of the mapping
    CHECK(pages(kMap, kMapSize, &first, &end) == nullptr && first == 0 && end == 4);
    CHECK(pages(kMap + kPage, 0, &first, &end) == nullptr && first == 1 && end == 1);                   // empty
    CHECK(pages(kMap, 0, &first, &end) == nullptr && first == 0 && end == 0);
    CHECK(pages(kMap + kPage + 8, 0, &first, &end) == nullptr && first == 1 && end == 1);
    CHECK_ERROR(pages(kMap + kMapSize - 1, 2, &first, &end), "split cache segment lies outside its mapping");
    CHECK_ERROR(pages(kMap - 1, 2, &first, &end), "split cache segment lies outside its mapping");
    CHECK_ERROR(pages(kMap, ~0ULL, &first, &end), "split cache segment lies outside its mapping");
    CHECK_ERROR(pages(~0ULL - 7, 16, &first, &end), "split cache segment lies outside its mapping");
    CHECK_ERROR(dyld_split_segment_pages(kMap, 8, kMap, kMapSize, 0, &first, &end), "split cache segment lies outside its mapping");

    // ---- header walker
    Segs s;
    CHECK(walk(header({ { 0x19, 72, 0x1000, 0x2000 }, { 0x2, 72, 0x5, 0x5 }, { 0x19, 72, 0x3000, 0 } }, 216), &s) == nullptr
          && s.v.size() == 2 && s.v[0].addr == 0x1000 && s.v[0].size == 0x2000 && s.v[1].addr == 0x3000 && s.v[1].size == 0);
    CHECK(walk(header({}, 0), &s) == nullptr && s.v.empty());
    {
        Cmd seg = { 0x19, 72, 0x1000, 0x2000 };
        memcpy(seg.segname, "__DATA_DIRTY_XYZ", 16);                                                // 16 bytes, no NUL
        seg.maxprot = 7; seg.initprot = 3;
        CHECK(walk(header({ seg }, 72), &s) == nullptr && s.v.size() == 1 && memcmp(s.v[0].name, "__DATA_DIRTY_XYZ", 16) == 0
              && s.v[0].maxprot == 7 && s.v[0].initprot == 3);
    }
    CHECK(walk(header({ { 0x2, 8, 0, 0 } }, 8), &s) == nullptr && s.v.empty());                        // a final command of exactly 8 bytes
    CHECK(walk(header({ { 0x19, 72, ~0ULL - 7, 7 } }, 72), &s) == nullptr && s.v.size() == 1);          // ends exactly at UINT64_MAX
    CHECK_ERROR(walk(header({ { 0x19, 72, 0x1000, 0x2000 }, { 0x2, 4, 0, 0 } }, 144), &s), "split cache image load command has an invalid size");
    CHECK(s.v.empty());                                                                                // no callback before a bad command
    CHECK_ERROR(walk(header({ { 0x19, 72, 0x1000, 0x2000 }, { 0x19, 72, ~0ULL - 3, 8 } }, 144), &s), "split cache image segment overflows");
    CHECK(s.v.empty());
    CHECK_ERROR(walk(header({ { 0x19, 72, 0, 0 } }, 72, 0xFEEDFACE), &s), "split cache image header has a bad magic");
    CHECK_ERROR(walk(header({ { 0x19, 72, 0, 0 } }, 72), &s, 20), "split cache image header is truncated");
    CHECK_ERROR(walk(header({ { 0x19, 72, 0, 0 } }, 72), &s, 32 + 71), "split cache image load commands exceed the readable bytes");
    CHECK_ERROR(walk(header({ { 0x19, 72, 0, 0 } }, 0xFFFFFFF0), &s), "split cache image load commands exceed the readable bytes");
    CHECK_ERROR(walk(header({ { 0x19, 0, 0, 0 } }, 72), &s), "split cache image load command has an invalid size");
    CHECK_ERROR(walk(header({ { 0x19, 4, 0, 0 } }, 72), &s), "split cache image load command has an invalid size");
    CHECK_ERROR(walk(header({ { 0x2, 76, 0, 0 }, { 0x2, 72, 0, 0 } }, 76), &s), "split cache image load command has an invalid size"); // not 8-aligned
    CHECK_ERROR(walk(header({ { 0x19, 80, 0, 0 } }, 72), &s), "split cache image load command has an invalid size");           // beyond sizeofcmds
    CHECK_ERROR(walk(header({ { 0x19, 0xFFFFFFF8, 0, 0 } }, 72), &s), "split cache image load command has an invalid size");   // wraps an offset sum
    CHECK_ERROR(walk(header({ { 0x2, 8, 0, 0 } }, 4), &s), "split cache image load command is truncated");                  // fewer than 8 bytes left
    CHECK_ERROR(walk(header({ { 0x19, 64, 0, 0 } }, 64), &s), "split cache image segment command is too small");
    CHECK_ERROR(walk(header({ { 0x19, 72, ~0ULL - 3, 8 } }, 72), &s), "split cache image segment overflows");
    CHECK(s.v.empty());

    // ---- bitmap
    {
        uint64_t bits[2] = { 0, 0 };
        CHECK(dyld_split_bit_set(bits, 70, 0) && dyld_split_bit_set(bits, 70, 63) && dyld_split_bit_set(bits, 70, 64) && dyld_split_bit_set(bits, 70, 69));
        CHECK(!dyld_split_bit_set(bits, 70, 70) && !dyld_split_bit_test(bits, 70, 70) && !dyld_split_bit_test(bits, 70, 1));
        CHECK(dyld_split_bit_test(bits, 70, 63) && dyld_split_bit_test(bits, 70, 64) && dyld_split_bit_test(bits, 70, 69));
        CHECK(dyld_split_bit_set(bits, 70, 63) && dyld_split_bit_test(bits, 70, 63));
        uint64_t raw[2] = { 0, 1ULL << 6 };                                                           // bit 70 set outside the 70-bit set
        CHECK(!dyld_split_bit_test(raw, 70, 70));
    }

    // ---- owner lookup at range boundaries
    {
        uint32_t image = 99;
        CHECK(dyld_split_find_owner(kRanges, 4, 0, &image) && image == 0);
        CHECK(dyld_split_find_owner(kRanges, 4, 0x3FFF, &image) && image == 0);
        CHECK(dyld_split_find_owner(kRanges, 4, 0x4000, &image) && image == 1);
        CHECK(dyld_split_find_owner(kRanges, 4, 0x9FFF, &image) && image == 1);
        CHECK(dyld_split_find_owner(kRanges, 4, 0xA000, &image) && image == 2);
        CHECK(dyld_split_find_owner(kRanges, 4, 0x13FFF, &image) && image == 3);
        CHECK(!dyld_split_find_owner(kRanges, 4, 0x14000, &image) && !dyld_split_find_owner(kRanges, 4, ~0ULL, &image) && !dyld_split_find_owner(kRanges, 0, 0, &image));
        const dyld_split_image_range gap[] = { { 0x1000, 0x2000, 7 }, { 0x3000, 0x4000, 8 } };
        CHECK(!dyld_split_find_owner(gap, 2, 0xFFF, &image) && !dyld_split_find_owner(gap, 2, 0x2000, &image) && !dyld_split_find_owner(gap, 2, 0x2FFF, &image));
        CHECK(dyld_split_find_owner(gap, 2, 0x3000, &image) && image == 8);
    }

    // ---- closure: X(0) -> object of Y(1) that straddles the page boundary at 0x8000 -> Z(2) -> Y (a cycle); W(3) -> X.
    // Page 2 holds slots of both Y and Z and is processed once, by whichever image reaches it first.
    {
        uint64_t visited[1] = { 0 };
        Model m = {};
        m.failImage = -1;
        CHECK(closure(0, &m, visited) == nullptr && m.order == std::vector<uint32_t>({ 0, 1, 2 }) && dyld_split_bit_test(visited, 4, 0)
              && dyld_split_bit_test(visited, 4, 1) && dyld_split_bit_test(visited, 4, 2) && !dyld_split_bit_test(visited, 4, 3));
        CHECK(closure(0, &m, visited) == nullptr && m.order.empty());                             // nothing new
        CHECK(closure(3, &m, visited) == nullptr && m.order == std::vector<uint32_t>({ 3 }));      // W: X, Y, Z are already done
        uint64_t again[1] = { 0 };
        Model m2 = {};
        m2.failImage = -1;
        CHECK(closure(2, &m2, again) == nullptr && m2.order == std::vector<uint32_t>({ 2, 1 }));  // Z's page-2 slots reach Y; Y's page 2 is done
        uint64_t zero[1] = { 0 };
        CHECK_ERROR(closure(0, &m2, zero, 1), "split cache image reference is out of range");      // an edge to an image >= imageCount
        uint64_t failed[1] = { 0 };
        Model m3 = {};
        m3.failImage = 1;
        CHECK_ERROR(closure(0, &m3, failed), "split cache test failure");                         // Y fails after reporting its edge to Z
        CHECK(m3.order == std::vector<uint32_t>({ 0, 1 }));                                        // the walk stops: Z is enqueued, never processed
    }

    if ( failures == 0 )
        printf("PASS split-cache-pages\n");
    return failures != 0;
}
