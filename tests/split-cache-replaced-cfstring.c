// Guest regression test for a split dyld shared cache run: a cache image that a Darling
// stand-in replaces (here CoreGraphics, served from disk) must still have its constant
// CFStrings usable. The cache copy of such an image keeps running for the exports the
// stand-in lacks, so its __cfstring entries must have Darling's __NSCFConstantString as
// their class, not the cache's own class that the Objective-C runtime never registered.
//
// Those exports are bound only from cache images, so a disk program cannot call them. The
// test reads the cache copy's __cfstring section directly (the whole cache stays mapped)
// and sends a message to a sample of the strings, each in a forked child with alarm(20),
// so a runaway forwarding recursion shows up as a signal and not as a hang.
//
// Exit codes: 0 PASS, 1 FAIL (the bug), 2 ERROR (setup problem), 77 SKIP (nothing to test).
#include <dlfcn.h>
#include <mach-o/loader.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <objc/message.h>
#include <objc/runtime.h>

extern const void *_dyld_get_shared_cache_range(size_t *length);

#define CG_PATH "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics"
#define PTR_MASK 0x0000ffffffffffffULL  // drops authentication and tag bits above the 48-bit VA range

struct cfstr { uint64_t isa, flags, chars, len; };

static uintptr_t gSlide;  // runtime address minus the address recorded in the cache

static int finish(const char *word, int code, const char *why) {
    printf("%s%s%s\n", word, why ? ": " : "", why ? why : "");
    return code;
}

static const uint8_t *cache_image(const uint8_t *cache, const char *path) {
    // dyld_cache_header: imagesOffsetSplit at 0x1c0, imagesCountSplit at 0x1c4; each entry is
    // {address, modTime, inode, pathFileOffset, pad}, 32 bytes. Zero means no split cache.
    uint32_t off = *(const uint32_t *)(cache + 0x1c0), n = *(const uint32_t *)(cache + 0x1c4);
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *e = cache + off + 32 * (size_t)i;
        if (!strcmp((const char *)cache + *(const uint32_t *)(e + 24), path))
            return (const uint8_t *)(uintptr_t)(*(const uint64_t *)e + gSlide);
    }
    return NULL;
}

static const struct cfstr *cfstring_section(const uint8_t *img, size_t *count) {
    const struct mach_header_64 *mh = (const void *)img;
    const uint8_t *lc = img + sizeof *mh;
    for (uint32_t i = 0; i < mh->ncmds; i++, lc += ((const struct load_command *)lc)->cmdsize) {
        if (((const struct load_command *)lc)->cmd != LC_SEGMENT_64) continue;
        const struct segment_command_64 *sg = (const void *)lc;
        const struct section_64 *s = (const void *)(sg + 1);
        for (uint32_t k = 0; k < sg->nsects; k++, s++)
            if (!strncmp(s->sectname, "__cfstring", 16)) {
                *count = s->size / sizeof(struct cfstr);
                return (const struct cfstr *)(uintptr_t)(s->addr + gSlide);
            }
    }
    return NULL;
}

static int read_uleb128(const uint8_t **p, const uint8_t *end, uint64_t *out) {
    uint64_t val = 0;
    for (unsigned sh = 0; sh < 64; sh += 7) {
        if (*p >= end) return -1;
        uint8_t b = *(*p)++;
        if (sh == 63 && b > 1) return -1;
        val |= (uint64_t)(b & 0x7f) << sh;
        if (!(b & 0x80)) { *out = val; return 0; }
    }
    return -1;
}

// Counts the exports of the cache copy that the loaded stand-in does not define.
static int walk_trie(const uint8_t *base, const uint8_t *trie_end, const uint8_t *p, char *name, size_t len, void *h,
                     unsigned depth, size_t *total, size_t *missing) {
    if (p < base || p >= trie_end) return -1;
    const uint8_t *end = p;
    uint64_t info = 0;
    if (read_uleb128(&end, trie_end, &info)) return -1;
    if (info > (uint64_t)(trie_end - end)) return -1;
    if (info) {
        (*total)++;
        if (len > 1 && !dlsym(h, name + 1)) (*missing)++;  // exports carry a leading underscore
    }
    const uint8_t *c = end + info;
    if (c >= trie_end) return -1;
    uint8_t kids = *c++;
    for (uint8_t i = 0; i < kids; i++) {
        if (depth >= 64) return -1;
        size_t l = len;
        while (c < trie_end && *c) {
            if (l >= 1023) return -1;
            name[l++] = (char)*c++;
        }
        if (c >= trie_end) return -1;
        c++;
        name[l] = 0;
        uint64_t off = 0;
        if (read_uleb128(&c, trie_end, &off)) return -1;
        if (off >= (uint64_t)(trie_end - base)) return -1;
        if (walk_trie(base, trie_end, base + off, name, l, h, depth + 1, total, missing)) return -1;
    }
    name[len] = 0;
    return 0;
}

static int kept_exports(const uint8_t *img, void *h, size_t *total, size_t *missing) {
    const struct mach_header_64 *mh = (const void *)img;
    const uint8_t *lc = img + sizeof *mh;
    uint32_t trie_off = 0, trie_size = 0;
    uint64_t le_vm = 0, le_fileoff = 0, le_size = 0;
    for (uint32_t i = 0; i < mh->ncmds; i++, lc += ((const struct load_command *)lc)->cmdsize) {
        uint32_t cmd = ((const struct load_command *)lc)->cmd;
        if (cmd == LC_SEGMENT_64 && !strncmp(((const struct segment_command_64 *)lc)->segname, "__LINKEDIT", 16)) {
            le_vm = ((const struct segment_command_64 *)lc)->vmaddr;
            le_fileoff = ((const struct segment_command_64 *)lc)->fileoff;
            le_size = ((const struct segment_command_64 *)lc)->filesize;
        } else if (cmd == LC_DYLD_EXPORTS_TRIE) {
            trie_off = ((const struct linkedit_data_command *)lc)->dataoff;
            trie_size = ((const struct linkedit_data_command *)lc)->datasize;
        }
    }
    if (!trie_size || !le_vm || trie_off < le_fileoff) return -1;
    uint64_t rel = (uint64_t)trie_off - le_fileoff;
    if (rel > le_size || trie_size > le_size - rel) return -1;
    char name[1024] = "";
    const uint8_t *trie = (const uint8_t *)(uintptr_t)(le_vm + rel + gSlide);
    return walk_trie(trie, trie + trie_size, trie, name, 0, h, 0, total, missing);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    void *h = dlopen(CG_PATH, RTLD_NOW);
    if (!h) return finish("ERROR", 2, "dlopen CoreGraphics failed");
    size_t len = 0, n = 0;
    const uint8_t *cache = _dyld_get_shared_cache_range(&len);
    if (!cache) return finish("ERROR", 2, "no shared cache is mapped");
    gSlide = (uintptr_t)cache - *(const uint64_t *)(cache + 0xe0);  // header: sharedRegionStart

    // Prove that CoreGraphics is the stand-in: its code must lie outside the cache.
    Dl_info di;
    void *fn = dlsym(h, "CGColorSpaceCreateDeviceRGB");
    if (!fn || !dladdr(fn, &di)) return finish("ERROR", 2, "cannot locate CoreGraphics code");
    printf("CoreGraphics code at %p (%s), cache %p..%p\n", fn, di.dli_fname, (const void *)cache,
           (const void *)(cache + len));
    if ((const uint8_t *)fn >= cache && (const uint8_t *)fn < cache + len)
        return finish("SKIP", 77, "CoreGraphics is served from the cache, no stand-in replaces it");

    const uint8_t *img = cache_image(cache, CG_PATH);
    if (!img) return finish("ERROR", 2, "cache has no CoreGraphics image (not a split cache?)");
    const struct cfstr *s = cfstring_section(img, &n);
    if (!s || !n) return finish("ERROR", 2, "cache CoreGraphics has no __cfstring section");
    size_t total = 0, missing = 0;
    if (kept_exports(img, h, &total, &missing)) return finish("ERROR", 2, "cannot read the cache CoreGraphics exports");
    printf("%zu of %zu cache CoreGraphics exports are not defined by the stand-in\n", missing, total);
    if (!missing) return finish("SKIP", 77, "the stand-in defines every export, the cache copy never runs");

    uint64_t want = (uint64_t)(uintptr_t)objc_lookUpClass("__NSCFConstantString") & PTR_MASK;
    if (!want) return finish("ERROR", 2, "class __NSCFConstantString is not registered");
    size_t wrong = 0;
    for (size_t i = 0; i < n; i++) if ((s[i].isa & PTR_MASK) != want) wrong++;
    printf("%zu of %zu cache CoreGraphics strings have a class other than __NSCFConstantString (%#llx); first isa %#llx\n",
           wrong, n, (unsigned long long)want, (unsigned long long)s[0].isa);
    int bad = wrong != 0;
    for (size_t i = 0; i < n; i += n / 5 + 1) {
        pid_t pid = fork();
        if (pid < 0) { printf("  string %zu: fork failed\n", i); bad = 1; continue; }
        if (pid == 0) {
            alarm(20);
            id o = (id)(uintptr_t)&s[i];
            unsigned long l = ((unsigned long (*)(id, SEL))objc_msgSend)(o, sel_registerName("length"));
            printf("  string %zu: length %lu\n", i, l);
            _exit(l == s[i].len ? 0 : 1);
        }
        int st = 0;
        waitpid(pid, &st, 0);
        if (WIFSIGNALED(st)) { printf("  string %zu: child killed by signal %d\n", i, WTERMSIG(st)); bad = 1; }
        else if (WEXITSTATUS(st)) { printf("  string %zu: child exit %d\n", i, WEXITSTATUS(st)); bad = 1; }
    }
    return bad ? finish("FAIL", 1, "constant strings of a replaced cache image have the wrong class") : finish("PASS", 0, NULL);
}
