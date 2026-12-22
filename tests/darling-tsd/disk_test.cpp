// The rewrite of on-disk (plain arm64) images, checked against assembler output and run on the host.
#include "test_support.h"

#include <sys/mman.h>
#include <unistd.h>

extern "C" {
    extern uint32_t oracle_disk_in[3], oracle_disk_out[3], oracle_disk_lone_in[2], oracle_disk_lone_out[2], oracle_disk_miss_in[5], oracle_disk_miss_out[5], oracle_disk_end[];
}

static thread_local void* diskSlot;

void testDiskRewrite() {
    {   uint32_t code[3]; memcpy(code, oracle_disk_in, sizeof(code)); size_t n = 0;
        CHECK(rewriteDiskTSDReads(code, 3, 0x170, &n) && n == 1 && memcmp(code, oracle_disk_out, sizeof(code)) == 0); }
    {   uint32_t code[2]; memcpy(code, oracle_disk_lone_in, sizeof(code)); size_t n = 0;
        CHECK(rewriteDiskTSDReads(code, 2, 0x170, &n) && n == 1 && memcmp(code, oracle_disk_lone_out, sizeof(code)) == 0); }
    {   uint32_t code[5]; memcpy(code, oracle_disk_miss_in, sizeof(code)); size_t n = 0;
        CHECK(rewriteDiskTSDReads(code, 5, 0x170, &n) && n == 3 && memcmp(code, oracle_disk_miss_out, sizeof(code)) == 0); }
    // the old TP+64 slot is gone: a different offset gives a different load
    {   uint32_t code[3]; memcpy(code, oracle_disk_in, sizeof(code)); size_t n = 0;
        CHECK(rewriteDiskTSDReads(code, 3, 64, &n) && code[1] != oracle_disk_out[1] && (code[1] & 0xFFC003FFU) == (oracle_disk_out[1] & 0xFFC003FFU)); }
    // a loader that names no slot: everything else is still rewritten, and the caller is told
    {   uint32_t code[5]; memcpy(code, oracle_disk_in, 12); memcpy(code + 3, oracle_disk_lone_in, 8); size_t n = 0;
        CHECK(!rewriteDiskTSDReads(code, 5, ~0UL, &n) && n == 2 && code[0] == oracle_disk_out[0] && code[1] == oracle_disk_in[1] && code[3] == oracle_disk_lone_out[0]); }
    // the count bounds the scan: an and just past the end is not touched
    {   uint32_t code[3]; memcpy(code, oracle_disk_in, sizeof(code)); size_t n = 0;
        CHECK(rewriteDiskTSDReads(code, 1, 0x170, &n) && n == 1 && code[1] == oracle_disk_in[1]); }
    { uint32_t none[1] = { 0xD503201FU }; size_t n = 7; CHECK(rewriteDiskTSDReads(none, 1, ~0UL, &n) && n == 0); }

    // run it: the rewritten pthread_self shape returns the thread's slot, the original returns what Linux has in TPIDRRO_EL0
    const unsigned long slotOffset = (uintptr_t)&diskSlot - (uintptr_t)__builtin_thread_pointer();
    const size_t page = (size_t)sysconf(_SC_PAGESIZE);
    uint32_t* code = (uint32_t*)mmap(nullptr, page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    memcpy(code, oracle_disk_in, 8);
    code[2] = 0xAA0903E0U;                                   // mov x0, x9
    code[3] = 0xD65F03C0U;                                   // ret
    __builtin___clear_cache((char*)code, (char*)code + 16);
    mprotect(code, page, PROT_READ | PROT_EXEC);
    static int marker;
    diskSlot = &marker;
    typedef void* (*Read)();
    CHECK(((Read)code)() == nullptr);                        // control: untranslated
    mprotect(code, page, PROT_READ | PROT_WRITE);
    size_t n = 0;
    CHECK(rewriteDiskTSDReads(code, 4, slotOffset, &n) && n == 1);
    __builtin___clear_cache((char*)code, (char*)code + 16);
    mprotect(code, page, PROT_READ | PROT_EXEC);
    CHECK(((Read)code)() == &marker);
    diskSlot = nullptr;
    CHECK(((Read)code)() == nullptr);
}

// The read-only pre-scan: true exactly when rewriteDiskTSDReads would rewrite something.
void testContainsTPIDRRORead() {
    const uint32_t nop = 0xD503201FU, hit = kMRSTPIDRRO | 9;
    CHECK(!containsTPIDRRORead(nullptr, 0));
    for (size_t count : { (size_t)1, (size_t)63, (size_t)64, (size_t)65, (size_t)200 }) {
        std::vector<uint32_t> clean(count, nop);
        CHECK(!containsTPIDRRORead(clean.data(), count));
        // first word, last word, and (past a whole 64-word chunk) the tail
        for (size_t at : { (size_t)0, count - 1, count > 64 ? (size_t)64 : count - 1 }) {
            std::vector<uint32_t> code(count, nop);
            code[at] = hit;
            CHECK(containsTPIDRRORead(code.data(), count));
            size_t n = 0;
            CHECK(rewriteDiskTSDReads(code.data(), count, 0x170, &n) && n == 1);
            CHECK(!containsTPIDRRORead(code.data(), count));
        }
    }
    // the count bounds the scan
    { uint32_t code[2] = { nop, hit }; CHECK(!containsTPIDRRORead(code, 1)); }
    // every register is a hit; one bit off in the opcode part is not (TPIDR_EL0, TPIDRRO_EL0 with a flipped bit)
    for (uint32_t reg = 0; reg != 32; ++reg) { uint32_t w = kMRSTPIDRRO | reg; CHECK(containsTPIDRRORead(&w, 1)); }
    for (int bit = 5; bit != 32; ++bit) { uint32_t w = kMRSTPIDRRO ^ (1U << bit); CHECK(!containsTPIDRRORead(&w, 1)); }
    { std::vector<uint32_t> code(100, kMRSTPIDRRO ^ (1U << 6)); CHECK(!containsTPIDRRORead(code.data(), code.size())); }
}
