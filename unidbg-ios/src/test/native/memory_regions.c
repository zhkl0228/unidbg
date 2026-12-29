// What the kernel tells of the memory of the process, and memory at a second address. Each function returns 0, or the line that does not
// have the value. On macOS those that main calls give 0 as well.
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <mach/mach.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <libkern/OSCacheControl.h>

#define API __attribute__((visibility("default")))
#define CHECK(...) do { if (!(__VA_ARGS__)) return __LINE__; } while (0)
#define SUCCESS(call) CHECK((call) == KERN_SUCCESS)
#define SELF mach_task_self()
#define PATH "/tmp/unidbg_regions"
#define PAGE 0x4000
#define BOTH (PROT_READ | PROT_WRITE)
#define ANONYMOUS (MAP_PRIVATE | MAP_ANON)

// Those that Frida takes the regions from, which are not in the headers for iOS
int proc_pidinfo(int pid, int flavor, uint64_t address, void *buffer, int size);
#define PROC_PIDREGIONINFO 7
#define PROC_PIDREGIONPATHINFO 8
#define PROC_PIDREGIONPATHINFO2 22

struct region_info { // struct proc_regionwithpathinfo
  uint32_t protection, max_protection, inheritance, flags;
  uint64_t offset;
  uint32_t behavior, user_wired_count, user_tag, pages_resident, pages_shared_now_private, pages_swapped_out, pages_dirtied, ref_count,
      shadow_depth, share_mode, private_pages_resident, shared_pages_resident, object_id, depth;
  uint64_t address, size;
  struct {
    uint32_t device;
    uint16_t mode, links;
    uint64_t number;
    uint32_t user, group;
    int64_t times[8];
    int64_t size, blocks;
    int32_t block_size;
    uint32_t flags, generation, raw_device;
    int64_t spare[2];
    int type, padding, file_system[2];
  } file;
  char path[1024];
};
#define WITHOUT_PATH ((int) offsetof(struct region_info, file))
#define WITH_PATH ((int) sizeof(struct region_info))

typedef struct vm_region_submap_info_64 submap_info;
typedef struct vm_region_submap_short_info_64 short_info;

// The region at the address, or the next one
static kern_return_t find(void **address, vm_size_t *size, void *info, mach_msg_type_number_t *count) {
  natural_t depth = 100;
  return vm_region_recurse_64(SELF, (vm_address_t *) address, size, &depth, (vm_region_recurse_info_t) info, count);
}

static int is_region(void *at, void *address, vm_size_t size, int protection) {
  void *found = at;
  vm_size_t length = 0;
  submap_info info;
  mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_V0_COUNT_64;
  if (find(&found, &length, &info, &count) != KERN_SUCCESS || count != VM_REGION_SUBMAP_INFO_V0_COUNT_64 || found != address || length != size
      || info.protection != protection || info.max_protection != 7 || info.is_submap
      || (info.share_mode != SM_PRIVATE && info.share_mode != SM_PRIVATE_ALIASED)) { // the latter for the parts of what was one region
    return 0;
  }
  short_info small;
  count = VM_REGION_SUBMAP_SHORT_INFO_COUNT_64;
  if (find(&found, &length, &small, &count) != KERN_SUCCESS || count != VM_REGION_SUBMAP_SHORT_INFO_COUNT_64 || small.protection != protection
      || small.max_protection != info.max_protection || (small.share_mode != SM_PRIVATE && small.share_mode != SM_PRIVATE_ALIASED)
      || small.inheritance != info.inheritance || small.offset != info.offset || small.is_submap) {
    return 0;
  }
  struct region_info region;
  return proc_pidinfo(getpid(), PROC_PIDREGIONINFO, (uint64_t) at, &region, WITHOUT_PATH) == WITHOUT_PATH && region.address == (uint64_t) address
      && region.size == size && region.protection == protection && region.max_protection == info.max_protection
      && region.share_mode == info.share_mode && region.inheritance == info.inheritance && region.offset == info.offset;
}

API int regions_of_memory() {
  char *memory = mmap(NULL, 5 * PAGE, PROT_NONE, ANONYMOUS, -1, 0); // around those that count, so that they stay regions of their own
  char *middle = memory + PAGE;
  CHECK(mprotect(middle, 3 * PAGE, BOTH) == 0);
  middle[0] = middle[PAGE] = middle[2 * PAGE] = 1;
  CHECK(is_region(middle, middle, 3 * PAGE, BOTH));
  CHECK(is_region(middle + PAGE + 5, middle, 3 * PAGE, BOTH)); // that has the address
  CHECK(mprotect(middle + PAGE, PAGE, PROT_READ) == 0);
  CHECK(is_region(middle + PAGE, middle + PAGE, PAGE, PROT_READ));
  CHECK(is_region(middle + 2 * PAGE, middle + 2 * PAGE, PAGE, BOTH));
  CHECK(munmap(middle + PAGE, PAGE) == 0);
  CHECK(is_region(middle + PAGE, middle + 2 * PAGE, PAGE, BOTH)); // the next one
  return munmap(memory, 5 * PAGE);
}

static int is_path(const char *path) {
  size_t length = strlen(path), expected = strlen(PATH);
  return length >= expected && strcmp(path + length - expected, PATH) == 0; // behind /private
}

API int regions_of_files() {
  unlink(PATH);
  int fd = open(PATH, O_RDWR | O_CREAT, 0600);
  CHECK(ftruncate(fd, 2 * PAGE) == 0);
  struct stat status;
  CHECK(fstat(fd, &status) == 0);
  char *memory = mmap(NULL, 4 * PAGE, PROT_NONE, ANONYMOUS, -1, 0);
  char *private = mmap(memory + PAGE, PAGE, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, PAGE);
  char *shared = mmap(memory + 2 * PAGE, PAGE, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0);
  CHECK(private == memory + PAGE && shared == memory + 2 * PAGE);
  struct region_info region;
  for (int i = 0; i < 2; i++) {
    memset(&region, 0x55, sizeof(region));
    CHECK(proc_pidinfo(getpid(), PROC_PIDREGIONPATHINFO, (uint64_t) (i ? shared : private) + 7, &region, WITH_PATH) == WITH_PATH);
    CHECK(region.address == (uint64_t) (i ? shared : private) && region.size == PAGE && region.offset == (i ? 0 : PAGE));
    CHECK(region.protection == PROT_READ && region.max_protection == 7 && region.share_mode == (i ? SM_SHARED : SM_COW) && region.inheritance == (i ? VM_INHERIT_SHARE : VM_INHERIT_COPY));
    CHECK(region.file.device == (uint32_t) status.st_dev && region.file.number == status.st_ino && region.file.mode == status.st_mode);
    CHECK(region.file.size == status.st_size && region.file.type == 1 && is_path(region.path));
    // Only regions with a file
    CHECK(proc_pidinfo(getpid(), PROC_PIDREGIONPATHINFO2, (uint64_t) memory + i * 2 * PAGE, &region, WITH_PATH) == WITH_PATH);
    CHECK(region.address == (uint64_t) (i ? shared : private) && region.offset == (i ? 0 : PAGE) && is_path(region.path));
  }
  CHECK(proc_pidinfo(getpid(), PROC_PIDREGIONPATHINFO, (uint64_t) memory, &region, WITH_PATH) == WITH_PATH && region.path[0] == 0);
  int only_read = open(PATH, O_RDONLY);
  CHECK(mmap(shared, PAGE, PROT_READ, MAP_SHARED | MAP_FIXED, only_read, 0) == shared && close(only_read) == 0);
  CHECK(proc_pidinfo(getpid(), PROC_PIDREGIONINFO, (uint64_t) shared, &region, WITHOUT_PATH) == WITHOUT_PATH && region.max_protection == (PROT_READ | PROT_EXEC));
  CHECK(munmap(memory, 4 * PAGE) == 0 && close(fd) == 0);
  return unlink(PATH);
}

// One region behind the other, up to the last
API int all_regions() {
  int stack = 0, found = 0, regions = 0;
  void *address = NULL, *own = (void *) &all_regions;
#if __has_feature(ptrauth_calls)
  own = __builtin_ptrauth_strip(own, 0);
#endif
  while (1) {
    void *before = address;
    vm_size_t size = 0;
    submap_info info;
    mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_V0_COUNT_64;
    kern_return_t result = find(&address, &size, &info, &count);
    if (result == KERN_INVALID_ADDRESS) {
      break;
    }
    CHECK(result == KERN_SUCCESS && address >= before && size != 0 && ++regions < 100000);
    char *end = (char *) address + size;
    found += (void *) &stack >= address && (char *) &stack < end && (info.protection & BOTH) == BOTH;
    found += own >= address && (char *) own < end && info.protection == (PROT_READ | PROT_EXEC);
    address = end;
  }
  CHECK(found == 2);
  struct region_info region;
  errno = 0;
  CHECK(proc_pidinfo(getpid(), PROC_PIDREGIONINFO, 0x7fffffffffff0000, &region, WITHOUT_PATH) == 0 && errno == EINVAL);
  return 0;
}

static kern_return_t remap(char *memory, vm_size_t size, int copy, char **other) {
  vm_prot_t current = 0, most = 0;
  *other = NULL;
  kern_return_t result = vm_remap(SELF, (vm_address_t *) other, size, 0, VM_FLAGS_ANYWHERE, SELF, (vm_address_t) memory, copy, &current, &most, VM_INHERIT_COPY);
  return result == KERN_SUCCESS && (current != BOTH || most != 7) ? KERN_PROTECTION_FAILURE : result;
}

// The same memory at two addresses
API int remapped() {
  char *memory = mmap(NULL, 3 * PAGE, BOTH, ANONYMOUS, -1, 0), *other, *third;
  strcpy(memory + PAGE, "before");
  SUCCESS(remap(memory + PAGE, 2 * PAGE, FALSE, &other));
  CHECK(other != memory + PAGE && strcmp(other, "before") == 0);
  strcpy(other, "by the second");
  CHECK(strcmp(memory + PAGE, "by the second") == 0);
  strcpy(memory + 2 * PAGE, "by the first");
  CHECK(strcmp(other + PAGE, "by the first") == 0);
  SUCCESS(remap(other, PAGE, FALSE, &third)); // and a third
  strcpy(third, "by the third");
  CHECK(strcmp(memory + PAGE, "by the third") == 0 && strcmp(other, "by the third") == 0);
  CHECK(mprotect(memory + PAGE, PAGE, PROT_READ) == 0); // which is only for that address
  other[0] = 'B';
  CHECK(memory[PAGE] == 'B' && third[0] == 'B');
  CHECK(munmap(memory, 3 * PAGE) == 0);
  CHECK(strcmp(other, "By the third") == 0 && strcmp(other + PAGE, "by the first") == 0);
  third[0] = 'b';
  CHECK(other[0] == 'b' && munmap(other, 2 * PAGE) == 0 && strcmp(third, "by the third") == 0);
  return munmap(third, PAGE);
}

// Code that is changed at its other address: not from main, macOS wants more for code that is written
API int rewritten_code() {
  uint32_t *code = mmap(NULL, PAGE, BOTH, ANONYMOUS, -1, 0);
  char *writable;
  SUCCESS(remap((char *) code, PAGE, FALSE, &writable));
  code[0] = 0x52800020; // mov w0, #1
  code[1] = 0xd65f03c0; // ret
  CHECK(mprotect(code, PAGE, PROT_READ | PROT_EXEC) == 0);
  sys_icache_invalidate(code, 8);
  int (*function)(void) = (int (*)(void)) code;
  for (int i = 1; i < 100; i++) {
    CHECK(function() == i);
    *(uint32_t *) writable = 0x52800000 | (i + 1) << 5;
    sys_dcache_flush(code, 4);
    sys_icache_invalidate(code, 4);
  }
  CHECK(munmap(writable, PAGE) == 0);
  return munmap(code, PAGE);
}

int main() {
  int failures = 0;
#define RUN(name) do { int line = name(); if (line) { printf("%s %d\n", #name, line); failures++; } } while (0)
  RUN(regions_of_memory);
  RUN(regions_of_files);
  RUN(all_regions);
  RUN(remapped);
  printf("%d failures\n", failures);
  return failures;
}
