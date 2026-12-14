// Guest test for the dyld introspection SPI (dyld_introspection.h): calls all 18 functions the way CoreSymbolication, ktrace and
// LLDB do, on the running process. Built as an arm64 Mach-O and run in a Darling guest. Without the exports in libdyld the
// binary aborts at the first call (symbol not found / trap stub), so a pass means every function is bound and answers.
// build: tests/dyld-introspection-guest.sh   run: in the guest, prints "PASS ..." lines and exits 0 when all checks hold.
#include "../include/mach-o/dyld_introspection.h"
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <stdio.h>
#include <string.h>
#include <uuid/uuid.h>

static int failures;
static uuid_t expected;
#define CHECK(cond, ...) do { if ( cond ) { printf("PASS " __VA_ARGS__); } else { failures++; printf("FAIL " __VA_ARGS__); } printf("\n"); } while (0)

static const struct mach_header_64* mainHeader(void) { return (const struct mach_header_64*)_dyld_get_image_header(0); }

static bool uuidOfHeader(const struct mach_header_64* mh, uuid_t out)
{
    const struct load_command* cmd = (const struct load_command*)(mh + 1);
    for (uint32_t i = 0; i != mh->ncmds; ++i, cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize)) {
        if ( cmd->cmd == LC_UUID ) { memcpy(out, ((const struct uuid_command*)cmd)->uuid, sizeof(uuid_t)); return true; }
    }
    return false;
}

int main(void)
{
    kern_return_t kr = KERN_FAILURE;

    // processes: the current task answers, any other task is refused with a kern_return_t and a NULL handle
    dyld_process_t self = dyld_process_create_for_current_task();
    CHECK(self != NULL, "create_for_current_task");
    dyld_process_t byTask = dyld_process_create_for_task(mach_task_self(), &kr);
    CHECK(byTask != NULL && kr == KERN_SUCCESS, "create_for_task(mach_task_self) kr=%d", kr);
    kr = KERN_SUCCESS;
    dyld_process_t other = dyld_process_create_for_task(MACH_PORT_NULL, &kr);
    CHECK(other == NULL && kr != KERN_SUCCESS, "create_for_task(other task) refused kr=%d", kr);
    CHECK(dyld_process_create_for_task(MACH_PORT_NULL, NULL) == NULL, "create_for_task(other task, kr=NULL)");
    kr = KERN_SUCCESS;
    CHECK(dyld_process_snapshot_create_for_process(NULL, &kr) == NULL && kr != KERN_SUCCESS, "snapshot_create(NULL process) kr=%d", kr);

    // snapshot and images
    kr = KERN_FAILURE;
    dyld_process_snapshot_t snap = dyld_process_snapshot_create_for_process(byTask, &kr);
    CHECK(snap != NULL && kr == KERN_SUCCESS, "snapshot_create kr=%d", kr);
    __block unsigned count = 0, mainSeen = 0, withInstallname = 0, withUuid = 0;
    __block bool mainTextOk = false, mainUuidOk = false, mainSegmentsAny = false;
    const struct mach_header_64* mh = mainHeader();
    const char* mainPath = _dyld_get_image_name(0);

    bool haveExpected = uuidOfHeader(mh, expected);
    dyld_process_snapshot_for_each_image(snap, ^(dyld_image_t image) {
        count++;
        const char* path = dyld_image_get_file_path(image);
        const char* install = dyld_image_get_installname(image);
        uuid_t u;
        if ( install != NULL ) withInstallname++;
        if ( dyld_image_copy_uuid(image, &u) ) withUuid++;
        if ( path != NULL && mainPath != NULL && strcmp(path, mainPath) == 0 ) {
            mainSeen++;
            mainUuidOk = haveExpected && dyld_image_copy_uuid(image, &u) && uuid_compare(u, expected) == 0;
            mainSegmentsAny = dyld_image_for_each_segment_info(image, ^(const char* name, uint64_t vmAddr, uint64_t vmSize, int perm) {
                if ( strcmp(name, "__TEXT") == 0 )
                    mainTextOk = (vmAddr == (uint64_t)(uintptr_t)mh) && vmSize != 0 && (perm & VM_PROT_READ) != 0;
            });
            // a main executable has no install name
            if ( install != NULL ) mainSeen = 100;
        }
    });
    CHECK(count == _dyld_image_count() || count + 1 >= _dyld_image_count(), "snapshot_for_each_image count=%u dyld=%u", count, _dyld_image_count());
    CHECK(mainSeen == 1, "main executable listed once by file path (%s)", mainPath);
    CHECK(mainUuidOk, "main executable uuid equals its LC_UUID");
    CHECK(mainSegmentsAny && mainTextOk, "main executable __TEXT segment info is its slid mach_header");
    CHECK(withInstallname > 0 && withUuid > 0, "dylibs report install names (%u) and uuids (%u)", withInstallname, withUuid);

    // segment content: handed out in place, unknown and over-long names are refused
    __block unsigned contentCalls = 0;
    __block bool contentOk = false, unknownOk = true;
    dyld_process_snapshot_for_each_image(snap, ^(dyld_image_t image) {
        const char* path = dyld_image_get_file_path(image);
        if ( path == NULL || mainPath == NULL || strcmp(path, mainPath) != 0 )
            return;
        bool r = dyld_image_content_for_segment(image, "__TEXT", ^(const void* content, uint64_t vmAddr, uint64_t vmSize) {
            contentCalls++;
            contentOk = (content == (const void*)mh) && vmAddr == (uint64_t)(uintptr_t)mh && vmSize != 0;
        });
        contentOk = contentOk && r;
        unknownOk = !dyld_image_content_for_segment(image, "__NOPE", ^(const void* c, uint64_t a, uint64_t s) { contentCalls += 100; })
                 && !dyld_image_content_for_segment(image, "__TEXT_longer_than_16_bytes", ^(const void* c, uint64_t a, uint64_t s) { contentCalls += 100; })
                 && !dyld_image_content_for_segment(image, NULL, ^(const void* c, uint64_t a, uint64_t s) { contentCalls += 100; });
    });
    CHECK(contentOk && contentCalls == 1, "content_for_segment(__TEXT) handed out once, in place");
    CHECK(unknownOk && contentCalls == 1, "content_for_segment refuses unknown, over-long and NULL names");
    CHECK(!dyld_image_copy_uuid(NULL, &(uuid_t){0}) && dyld_image_get_file_path(NULL) == NULL && dyld_image_get_installname(NULL) == NULL,
          "image accessors tolerate a NULL image");

    // shared caches: none is reported; the handle-taking calls answer neutrally for NULL
    CHECK(dyld_process_snapshot_get_shared_cache(snap) == NULL, "snapshot_get_shared_cache is NULL (no cache reported)");
    __block unsigned caches = 0;
    dyld_for_each_installed_shared_cache(^(dyld_shared_cache_t c) { caches++; });
    CHECK(caches == 0, "for_each_installed_shared_cache calls nothing");
    uuid_t cu; memset(cu, 0xAA, sizeof(cu));
    dyld_shared_cache_copy_uuid(NULL, &cu);
    uuid_t zero; memset(zero, 0, sizeof(zero));
    CHECK(uuid_compare(cu, zero) == 0, "shared_cache_copy_uuid(NULL) zeroes the uuid");
    CHECK(dyld_shared_cache_get_base_address(NULL) == 0 && dyld_shared_cache_get_mapped_size(NULL) == 0 && !dyld_shared_cache_is_mapped_private(NULL),
          "shared_cache base/size/private answer 0/0/false for NULL");
    __block unsigned cacheImages = 0;
    dyld_shared_cache_for_each_image(NULL, ^(dyld_image_t i) { cacheImages++; });
    CHECK(cacheImages == 0, "shared_cache_for_each_image(NULL) calls nothing");

    dyld_process_snapshot_for_each_image(NULL, ^(dyld_image_t i) { failures++; });
    dyld_process_snapshot_dispose(snap);
    dyld_process_snapshot_dispose(NULL);
    dyld_process_dispose(byTask);
    dyld_process_dispose(self);
    dyld_process_dispose(NULL);
    printf("%s (%d failures)\n", failures ? "FAILED" : "ALL PASS", failures);
    return failures ? 1 : 0;
}
