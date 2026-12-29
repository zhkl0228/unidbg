// What /proc/self/maps tells. Every function gives a number whose digits tell what was right; for the functions that do not
// need the linker of Android, ProcessMapsTest expects what Linux gives, for which this file is compiled with -DMAIN.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <link.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#ifndef TMP
#define TMP "/data/local/tmp/memory_map"
#endif
#ifndef PT_GNU_RELRO
#define PT_GNU_RELRO 0x6474e552
#endif
#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#endif
#define PAGE 0x1000L
#define START(address) ((address) & ~(PAGE - 1))
#define END(address) START((address) + PAGE - 1)

struct line {
  uintptr_t start, end;
  char prot[5];
  uint64_t offset;
  unsigned major, minor;
  uint64_t inode;
  char name[256];
  int name_column; // -1 without a name
};

static struct line lines[1024];
static char content[512 * 1024];

static int read_lines(const char *path) {
  int fd = open(path, O_RDONLY);
  int size = 0, length;
  while ((length = read(fd, content + size, sizeof(content) - 1 - size)) > 0) size += length;
  close(fd);
  content[size] = 0;
  int count = 0;
  for (char *text = content; *text; count++) {
    char *end = strchr(text, '\n');
    *end = 0;
    struct line *line = &lines[count];
    memset(line, 0, sizeof(*line));
    int read = 0;
    sscanf(text, "%" SCNxPTR "-%" SCNxPTR " %4s %" SCNx64 " %x:%x %" SCNu64 "%n", &line->start, &line->end, line->prot, &line->offset, &line->major,
        &line->minor, &line->inode, &read);
    const char *name = text + read + strspn(text + read, " ");
    line->name_column = *name ? name - text : -1;
    snprintf(line->name, sizeof(line->name), "%s", name);
    text = end + 1;
  }
  return count;
}

static int line_count;

static struct line *find(const void *address) {
  for (int i = 0; i < line_count; i++) {
    if ((uintptr_t) address >= lines[i].start && (uintptr_t) address < lines[i].end) return &lines[i];
  }
  return NULL;
}

static struct line *look_up(const void *address) {
  line_count = read_lines("/proc/self/maps");
  return find(address);
}

// Whether there is exactly this mapping.
static int is(const struct line *line, const void *start, long size, const char *prot, const char *name) {
  return line && line->start == (uintptr_t) start && line->end == (uintptr_t) start + size && strcmp(line->prot, prot) == 0 && strcmp(line->name, name) == 0;
}

static int is_file(const struct line *line, const struct stat *st) {
  return line->inode == st->st_ino && line->major == major(st->st_dev) && line->minor == minor(st->st_dev);
}

static int in_order() {
  for (int i = 0; i < line_count; i++) {
    if (lines[i].start % PAGE || lines[i].end % PAGE || lines[i].offset % PAGE || lines[i].start >= lines[i].end || (i && lines[i].start < lines[i - 1].end)) return 0;
  }
  return line_count > 0;
}

static int put(const char *path, long size) {
  char *data = malloc(size);
  for (long i = 0; i < size; i++) data[i] = (char) ('a' + i / PAGE);
  int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
  write(fd, data, size);
  free(data);
  return fd;
}

static char zero[5 * PAGE];
static int value = 5;
static int *const relocated = &value;

// Every segment of a library at the page and with the offset that its program header has.
static int has_segments(const char *base, const struct stat *st) {
  const ElfW(Ehdr) *header = (const ElfW(Ehdr) *) base;
  const ElfW(Phdr) *ph = (const ElfW(Phdr) *) (base + header->e_phoff);
  uintptr_t relro = 0, relro_end = 0;
  for (int i = 0; i < header->e_phnum; i++) {
    if (ph[i].p_type == PT_GNU_RELRO) {
      relro = START((uintptr_t) base + ph[i].p_vaddr);
      relro_end = END((uintptr_t) base + ph[i].p_vaddr + ph[i].p_memsz);
    }
  }
  int found = 0;
  for (int i = 0; i < header->e_phnum; i++) {
    if (ph[i].p_type != PT_LOAD) continue;
    uintptr_t address = (uintptr_t) base + ph[i].p_vaddr;
    for (uintptr_t page = START(address); page < END(address + ph[i].p_filesz); page += PAGE) {
      struct line *line = find((void *) page);
      int read_only = page >= relro && page < relro_end;
      if (!line || line->offset + (page - line->start) != START(ph[i].p_offset) + (page - START(address)) || !is_file(line, st)) return 0;
      if (line->prot[0] != 'r' || line->prot[1] != ((ph[i].p_flags & PF_W) && !read_only ? 'w' : '-') || line->prot[2] != (ph[i].p_flags & PF_X ? 'x' : '-') || line->prot[3] != 'p') return 0;
      found++;
    }
  }
  return found > 0;
}

int library_mappings() {
  int result = 0;
  zero[4 * PAGE] = (char) *relocated;
  Dl_info info;
  dladdr(&value, &info);
  struct line *line = look_up(info.dli_fbase);
  result = result * 10 + in_order();
  result = result * 10 + (line && line->start == (uintptr_t) info.dli_fbase && line->offset == 0 && strstr(line->name, "/libmemory_map.so") != NULL);
  struct stat st;
  int found = line && stat(line->name, &st) == 0;
  result = result * 10 + (found && has_segments(info.dli_fbase, &st));
  dladdr(&strlen, &info);
  line = find(info.dli_fbase);
  found = line && stat(line->name, &st) == 0;
  result = result * 10 + (found && strstr(line->name, "/libc.so") != NULL && has_segments(info.dli_fbase, &st));
  line = find(&relocated); // read-only after the relocations
  result = result * 10 + (line && strcmp(line->prot, "r--p") == 0 && line->inode != 0);
  line = find(&zero[4 * PAGE]);
  result = result * 10 + (line && strcmp(line->prot, "rw-p") == 0 && line->inode == 0 && line->offset == 0 && line->major == 0 && line->minor == 0);
  return result;
}

// What the linker calls the memory of a library that is zero.
int zero_memory_name() {
  struct line *line = look_up(&zero[4 * PAGE]);
  return line->name[0] == 0 ? 0 : strcmp(line->name, "[anon:.bss]") == 0 ? 1 : 2;
}

int mapped_files() {
  int result = 0;
  struct stat st;
  int fd = put(TMP, 4 * PAGE);
  fstat(fd, &st);
  char *private = mmap(NULL, 3 * PAGE, PROT_READ, MAP_PRIVATE, fd, PAGE);
  char *shared = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 2 * PAGE);
  close(fd);
  struct line *line = look_up(private);
  result = result * 10 + (is(line, private, 3 * PAGE, "r--p", TMP) && line->offset == PAGE && is_file(line, &st));
  line = find(shared);
  result = result * 10 + (is(line, shared, 2 * PAGE, "rw-s", TMP) && line->offset == 2 * PAGE && is_file(line, &st));
  // In the middle
  mprotect(private + PAGE, PAGE, PROT_READ | PROT_WRITE);
  line = look_up(private);
  result = result * 10 + (is(line, private, PAGE, "r--p", TMP) && line->offset == PAGE);
  line = find(private + PAGE);
  result = result * 10 + (is(line, private + PAGE, PAGE, "rw-p", TMP) && line->offset == 2 * PAGE);
  line = find(private + 2 * PAGE);
  result = result * 10 + (is(line, private + 2 * PAGE, PAGE, "r--p", TMP) && line->offset == 3 * PAGE);
  // What was writable stays apart
  mprotect(private + PAGE, PAGE, PROT_READ);
  line = look_up(private + PAGE);
  result = result * 10 + (is(line, private + PAGE, PAGE, "r--p", TMP) && line->offset == 2 * PAGE);
  munmap(private, 3 * PAGE);
  unlink(TMP);
  line = look_up(shared);
  result = result * 10 + (is(line, shared, 2 * PAGE, "rw-s", TMP " (deleted)") && is_file(line, &st));
  munmap(shared, PAGE);
  line = look_up(shared + PAGE);
  result = result * 10 + (find(shared) == NULL && is(line, shared + PAGE, PAGE, "rw-s", TMP " (deleted)") && line->offset == 3 * PAGE);
  munmap(shared + PAGE, PAGE);
  return result;
}

int joined_mappings() {
  int result = 0;
  int fd = put(TMP, 4 * PAGE);
  char *memory = mmap(NULL, 3 * PAGE, PROT_READ, MAP_PRIVATE, fd, PAGE);
  mprotect(memory + PAGE, PAGE, PROT_NONE);
  result = result * 10 + is(look_up(memory + PAGE), memory + PAGE, PAGE, "---p", TMP);
  mprotect(memory + PAGE, PAGE, PROT_READ);
  result = result * 10 + is(look_up(memory), memory, 3 * PAGE, "r--p", TMP);
  // What comes next in the file, and what does not
  mmap(memory + PAGE, PAGE, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 2 * PAGE);
  result = result * 10 + is(look_up(memory), memory, 3 * PAGE, "r--p", TMP);
  mmap(memory + PAGE, PAGE, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 0);
  result = result * 10 + (is(look_up(memory), memory, PAGE, "r--p", TMP) && is(find(memory + PAGE), memory + PAGE, PAGE, "r--p", TMP));
  munmap(memory, 3 * PAGE);
  close(fd);
  unlink(TMP);
  return result;
}

// The function mremap of Android 4.4 takes no address.
static char *remap(void *memory, long old_pages, long new_pages, int flags, void *address) {
  return (char *) syscall(__NR_mremap, memory, old_pages * PAGE, new_pages * PAGE, flags, address);
}

int moved_mappings() {
  int result = 0;
  int fd = put(TMP, 4 * PAGE);
  char *memory = mmap(NULL, 2 * PAGE, PROT_READ, MAP_SHARED, fd, PAGE);
  close(fd);
  char *space = mmap(NULL, 8 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  char *moved = remap(memory, 2, 3, MREMAP_MAYMOVE | MREMAP_FIXED, space + PAGE);
  struct line *line = look_up(moved);
  result = result * 10 + (moved == space + PAGE && is(line, moved, 3 * PAGE, "r--s", TMP) && line->offset == PAGE);
  result = result * 10 + (find(memory) == NULL && moved[2 * PAGE] == 'd');
  munmap(space, 8 * PAGE);
  unlink(TMP);
  return result;
}

#ifndef MREMAP_DONTUNMAP
#define MREMAP_DONTUNMAP 4
#endif

static int fails(void *memory, long old_pages, long new_pages, int flags, void *address) {
  errno = 0;
  return remap(memory, old_pages, new_pages, flags, address) == MAP_FAILED ? errno : 0;
}

// Memory that moves out of a range that stays mapped. 2 for a kernel that does not know the flag.
int kept_mapping() {
  int result = 0;
  char *space = mmap(NULL, 16 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), *memory = space + PAGE;
  mprotect(memory, 4 * PAGE, PROT_READ | PROT_WRITE);
  memory[0] = 'a';
  memory[3 * PAGE - 1] = 'c';
  char *moved = remap(memory, 4, 4, MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP, space + 8 * PAGE);
  if (moved == MAP_FAILED && errno == EINVAL) {
    munmap(space, 16 * PAGE);
    return 2;
  }
  struct line *line = look_up(moved);
  result = result * 10 + (moved == space + 8 * PAGE && is(line, moved, 4 * PAGE, "rw-p", "") && is(find(memory), memory, 4 * PAGE, "rw-p", ""));
  result = result * 10 + (moved[0] == 'a' && moved[3 * PAGE - 1] == 'c' && memory[0] == 0 && memory[3 * PAGE - 1] == 0);
  memory[0] = 'b';
  char *page = remap(memory, 1, 1, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, NULL); // anywhere
  result = result * 10 + (page != MAP_FAILED && page[0] == 'b' && memory[0] == 0 && moved[0] == 'a');
  munmap(page, PAGE);
  result = result * 10 + (fails(memory, 1, 2, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, NULL) == EINVAL && fails(memory, 1, 1, MREMAP_DONTUNMAP, NULL) == EINVAL);
  munmap(space, 16 * PAGE);
  return result;
}

// Where memory goes that gets longer, and what does not work.
int longer_mapping() {
  int result = 0;
  char *space = mmap(NULL, 16 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0), *memory = space + PAGE;
  mprotect(memory, 2 * PAGE, PROT_READ | PROT_WRITE);
  munmap(memory + 2 * PAGE, 2 * PAGE);
  memory[0] = 'a';
  char *longer = remap(memory, 2, 4, MREMAP_MAYMOVE, NULL);
  result = result * 10 + (longer == memory && memory[0] == 'a' && memory[4 * PAGE - 1] == 0 && is(look_up(memory), memory, 4 * PAGE, "rw-p", ""));
  result = result * 10 + (fails(memory, 4, 5, 0, NULL) == ENOMEM);
  longer = remap(memory, 4, 5, MREMAP_MAYMOVE, NULL);
  result = result * 10 + (longer != MAP_FAILED && longer != memory && longer[0] == 'a' && look_up(longer) && find(memory) == NULL);
  result = result * 10 + (fails(longer, 2, 2, MREMAP_MAYMOVE | MREMAP_FIXED, longer + PAGE) == EINVAL && fails(memory, 1, 1, MREMAP_MAYMOVE, NULL) == EFAULT);
  munmap(longer, 5 * PAGE);
  munmap(space, 16 * PAGE);
  return result;
}

int shared_memory() {
  int result = 0;
  char *shared = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  struct line *line = look_up(shared);
  result = result * 10 + (is(line, shared, 2 * PAGE, "rw-s", "/dev/zero (deleted)") && line->offset == 0 && line->inode != 0);
  uint64_t inode = line->inode;
  char *other = mmap(NULL, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  line = look_up(other);
  result = result * 10 + (is(line, other, 2 * PAGE, "rw-s", "/dev/zero (deleted)") && line->inode != 0 && line->inode != inode);
  munmap(shared, 2 * PAGE);
  munmap(other, 2 * PAGE);
  return result;
}

static int set_name(void *address, unsigned long length, const char *name) {
  errno = 0;
  return prctl(PR_SET_VMA, 0UL, address, length, name) == 0 ? 0 : errno;
}

int named_memory() {
  int result = 0;
  char *space = mmap(NULL, 8 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  char *memory = space + PAGE;
  mprotect(memory, 4 * PAGE, PROT_READ | PROT_WRITE);
  char name[] = "of a test";
  result = result * 10 + (set_name(memory + PAGE, PAGE + 1, name) == 0); // two pages
  struct line *line = look_up(memory);
  result = result * 10 + is(line, memory, PAGE, "rw-p", "");
  result = result * 10 + is(find(memory + PAGE), memory + PAGE, 2 * PAGE, "rw-p", "[anon:of a test]");
  result = result * 10 + is(find(memory + 3 * PAGE), memory + 3 * PAGE, PAGE, "rw-p", "");
  result = result * 10 + (set_name(memory + 1, PAGE, name) == EINVAL && set_name(memory, 0, name) == 0 && prctl(PR_SET_VMA, 1UL, memory, PAGE, name) == -1 && errno == EINVAL);
  result = result * 10 + (set_name(memory + PAGE, 2 * PAGE, NULL) == 0 && is(look_up(memory), memory, 4 * PAGE, "rw-p", ""));
  // What is mapped gets the name although there is a hole
  munmap(memory + PAGE, PAGE);
  result = result * 10 + (set_name(memory, 3 * PAGE, name) == ENOMEM);
  line = look_up(memory);
  result = result * 10 + (is(line, memory, PAGE, "rw-p", "[anon:of a test]") && is(find(memory + 2 * PAGE), memory + 2 * PAGE, PAGE, "rw-p", "[anon:of a test]"));
  munmap(space, 8 * PAGE);
  return result;
}

// 1 when the memory of a file is left as it is, 2 when that is an error.
int name_of_file_memory() {
  int fd = put(TMP, PAGE);
  char *memory = mmap(NULL, PAGE, PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  int error = set_name(memory, PAGE, "of a test");
  int same = is(look_up(memory), memory, PAGE, "r--p", TMP);
  munmap(memory, PAGE);
  unlink(TMP);
  return !same ? 0 : error == 0 ? 1 : error == EBADF ? 2 : 3;
}

int heap() {
  char *start = (char *) syscall(__NR_brk, 0);
  char *end = (char *) syscall(__NR_brk, start + 3 * PAGE);
  struct line *line = look_up(end - 1);
  return end == start + 3 * PAGE && line && line->end == (uintptr_t) end && strcmp(line->prot, "rw-p") == 0 && strcmp(line->name, "[heap]") == 0;
}

static char *move_break(char *end) {
  return (char *) syscall(__NR_brk, end);
}

// It may end anywhere, asking for it changes nothing, and it does not grow into other memory.
int program_break() {
  char *before = move_break(NULL), *start = (char *) (((uintptr_t) before + PAGE - 1) & -PAGE);
  int result = move_break(start + PAGE + 100) == start + PAGE + 100;
  start[2 * PAGE - 1] = 7;
  result = result * 10 + (move_break(NULL) == start + PAGE + 100 && move_break((char *) PAGE) == start + PAGE + 100);
  result = result * 10 + (move_break(start + 2 * PAGE) == start + 2 * PAGE && start[2 * PAGE - 1] == 7);
  move_break(start + PAGE);
  move_break(start + 2 * PAGE);
  result = result * 10 + (start[2 * PAGE - 1] == 0); // that is new memory

  char *other = mmap(start + 10 * PAGE, PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
  result = result * 10 + (move_break(start + 10 * PAGE) == start + 2 * PAGE && move_break(start + 20 * PAGE) == start + 2 * PAGE);
  result = result * 10 + (move_break(start + 9 * PAGE) == start + 9 * PAGE); // a page between them stays free
  munmap(other, PAGE);
  return result * 10 + (move_break(before) == before);
}

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

static char *map_at(void *address, long pages, int flags) {
  return mmap(address, pages * sysconf(_SC_PAGESIZE), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | flags, -1, 0);
}

// Where memory goes that is wanted at an address
int wanted_addresses() {
  long page = sysconf(_SC_PAGESIZE);
  char *space = map_at(NULL, 8, 0);
  munmap(space, 8 * page);
  char *wanted = map_at(space + 2 * page, 2, 0);
  int result = wanted == space + 2 * page;
  *wanted = 5;
  char *other = map_at(space + page, 2, 0); // the second page of it is taken
  result += 10 * (other != MAP_FAILED && other != space + page && *wanted == 5);
  munmap(other, 2 * page); // which may be right behind
  char *unaligned = map_at(space + 5 * page + 1, 1, 0);
  result += 100 * (unaligned == space + 5 * page);
  char variable = 7;
  char *stack = map_at(&variable, 1, 0);
  result += 1000 * (stack != MAP_FAILED && variable == 7 && *stack == 0);
  munmap(stack, page);
  errno = 0;
  char *kept = map_at(space + page, 2, MAP_FIXED_NOREPLACE);
  result += 10000 * (kept == MAP_FAILED && errno == EEXIST ? 1 : kept != space + page ? 2 : 0);
  if (kept != MAP_FAILED) munmap(kept, 2 * page);
  kept = map_at(space + 6 * page, 1, MAP_FIXED_NOREPLACE);
  result += 100000 * (kept == space + 6 * page && *wanted == 5);
  char *lowest = map_at((void *) 0x1000, 1, 0);
  result += 1000000 * (lowest != MAP_FAILED && lowest != (char *) 0x1000);
  return result;
}

// The column of all names.
int name_column() {
  line_count = read_lines("/proc/self/maps");
  int column = -1;
  for (int i = 0; i < line_count; i++) {
    if (lines[i].name_column == -1) continue;
    if (column != -1 && lines[i].name_column != column) return 0;
    column = lines[i].name_column;
  }
  return column;
}

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static int step;
static pid_t thread_id;
static char *thread_variable;
static char name_by_thread[256];

// What the mapping at the address is called for this thread.
static const char *name_for(pid_t thread, const void *address) {
  char path[64];
  snprintf(path, sizeof(path), "/proc/self/task/%d/maps", thread);
  line_count = read_lines(path);
  struct line *line = find(address);
  return line ? line->name : "none";
}

static void set_step(int next) {
  pthread_mutex_lock(&mutex);
  step = next;
  pthread_cond_broadcast(&changed);
  pthread_mutex_unlock(&mutex);
}

static void wait_for(int expected) {
  pthread_mutex_lock(&mutex);
  while (step != expected) pthread_cond_wait(&changed, &mutex);
  pthread_mutex_unlock(&mutex);
}

static void *run(void *arg) {
  char variable = 1;
  thread_variable = &variable;
  thread_id = syscall(__NR_gettid);
  struct line *line = look_up(&variable);
  snprintf(name_by_thread, sizeof(name_by_thread), "%s", line ? line->name : "none");
  set_step(1);
  wait_for(2);
  return arg;
}

// What the stack of a thread is called: 1 for [stack:<id>], 2 for [anon:stack_and_tls:<id>]
int thread_stack() {
  char variable = 1;
  step = 0;
  pthread_t thread;
  pthread_create(&thread, NULL, run, NULL);
  wait_for(1);
  int result = strcmp(look_up(&variable)->name, "[stack]") == 0;
  struct line *line = find(thread_variable);
  char of_kernel[64], of_library[64];
  snprintf(of_kernel, sizeof(of_kernel), "[stack:%d]", thread_id);
  snprintf(of_library, sizeof(of_library), "[anon:stack_and_tls:%d]", thread_id);
  const char *name = line ? line->name : "none";
  result = result * 10 + (strcmp(name, of_kernel) == 0 ? 1 : strcmp(name, of_library) == 0 ? 2 : 0);
  result = result * 10 + (strcmp(name, name_by_thread) == 0);
  name = name_for(thread_id, thread_variable);
  result = result * 10 + (strcmp(name, "[stack]") == 0 ? 1 : strcmp(name, of_library) == 0 ? 2 : 0);
  result = result * 10 + (strcmp(name_for(thread_id, &variable), "[stack]") == 0);
  result = result * 10 + (strcmp(name_for(getpid(), &variable), "[stack]") == 0);
  set_step(2);
  pthread_join(thread, NULL);
  return result;
}

static int is_line(const struct line *line, const char *prot, const char *name) {
  return line != NULL && strcmp(line->prot, prot) == 0 && strcmp(line->name, name) == 0;
}

// The runtime for Java protects a page of the stack of the main thread, to find out when that overflows
int protected_stack() {
  volatile char variable = 1;
  size_t page = getpagesize();
  char *guard = (char *) ((uintptr_t) &variable & -page) - 64 * page;
  *(volatile char *) (guard - page) = 1; // makes the stack as large
  int result = mprotect(guard, page, PROT_NONE) == 0;
  struct line *line = look_up((const void *) &variable);
  result += 10 * (is_line(line, "rw-p", "[stack]") && line->start == (uintptr_t) guard + page);
  line = look_up(guard);
  result += 100 * (is_line(line, "---p", "") && line->start == (uintptr_t) guard && line->end == (uintptr_t) guard + page);
  result += 1000 * is_line(look_up(guard - 1), "rw-p", "");
  mprotect(guard, page, PROT_READ | PROT_WRITE);
  line = look_up((const void *) &variable);
  result += 10000 * (is_line(line, "rw-p", "[stack]") && line->start < (uintptr_t) guard);
  return result;
}

#ifdef MAIN
#define SHOW(function) printf(#function " %d\n", function())
int main() {
  SHOW(mapped_files);
  SHOW(joined_mappings);
  SHOW(moved_mappings);
  SHOW(kept_mapping);
  SHOW(longer_mapping);
  SHOW(shared_memory);
  SHOW(named_memory);
  SHOW(name_of_file_memory);
  SHOW(heap);
  SHOW(name_column);
  SHOW(wanted_addresses);
  SHOW(protected_stack);
  return 0;
}
#endif
