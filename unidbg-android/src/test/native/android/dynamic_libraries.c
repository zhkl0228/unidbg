// Loads libraries as dlopen does, from files of its own above all. Every function gives a number whose digits tell what happened;
// DynamicLibrariesTest expects what the linker of Android does by its source, and that of Linux where they do the same, for
// which this file is compiled with -DMAIN.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>

#ifndef __NR_memfd_create
#ifdef __arm__
#define __NR_memfd_create 385
#else
#define __NR_memfd_create 279
#endif
#endif

#ifdef __LP64__
#define SYSTEM_LIBRARIES "/system/lib64/"
#else
#define SYSTEM_LIBRARIES "/system/lib/"
#endif

#ifndef PLUGINS
#define PLUGINS "/data/local/plugins/" // where the test has libplugin.so and libplugin_user.so
#endif
#ifndef DIR_PATH
#define DIR_PATH "/data/local/tmp/"
#endif
#define PLUGIN DIR_PATH "copy.so"

// What the plugins told since the last time, and what the init functions of this library and that got.
static char events[20];

void record_event(char event) {
  size_t length = strlen(events);
  if (length + 1 < sizeof(events)) {
    events[length] = event;
  }
}

static int argument_count;
static char **arguments, **environment;

void record_arguments(int argc, char **argv, char **envp) {
  argument_count = argc;
  arguments = argv;
  environment = envp;
}

static int has_arguments() {
  extern char **environ;
  return argument_count == 1 && arguments[0][0] != 0 && arguments[1] == NULL && strcmp(environment[0], environ[0]) == 0;
}

__attribute__((constructor)) static void start(int argc, char **argv, char **envp) {
  record_arguments(argc, argv, envp);
}

static int happened(const char *expected) {
  int same = strcmp(events, expected) == 0;
  memset(events, 0, sizeof(events));
  return same;
}

// Appends a file to another from the end of the page on.
static void append(const char *from, int to) {
  int fd = open(from, O_RDONLY);
  char buffer[4096];
  long size;
  while ((size = read(fd, buffer, sizeof(buffer))) > 0) {
    write(to, buffer, size);
  }
  close(fd);
}

static void copy(const char *from, const char *to) {
  int fd = open(to, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  append(from, fd);
  close(fd);
}

static int next_value(void *library) {
  int (*function)(void) = (int (*)(void)) dlsym(library, "next_value");
  return function == NULL ? -1 : function();
}

static int has_path(void *library, const char *path) {
  Dl_info info;
  void *function = dlsym(library, "next_value");
  return dladdr(function, &info) != 0 && strcmp(info.dli_fname, path) == 0;
}

int by_path() {
  copy(PLUGINS "libplugin.so", PLUGIN);
  void *library = dlopen(PLUGIN, RTLD_NOW);
  int result = library != NULL && happened("s") && next_value(library) == 42;
  result = result * 10 + has_path(library, PLUGIN);
  unlink(DIR_PATH "link.so");
  symlink(PLUGIN, DIR_PATH "link.so");
  void *again = dlopen(PLUGIN, RTLD_NOW), *linked = dlopen(DIR_PATH "link.so", RTLD_NOW);
  result = result * 10 + (again == library && linked == library && happened("") && next_value(library) == 43);
  chdir(DIR_PATH);
  void *relative = dlopen("./copy.so", RTLD_NOW);
  result = result * 10 + (relative == library && dlopen("copy.so", RTLD_NOW) == NULL); // without a slash it is no path
  result = result * 10 + (dlclose(library) == 0 && dlclose(again) == 0 && dlclose(linked) == 0 && happened("") && next_value(library) == 44);
  return result * 10 + (dlclose(relative) == 0 && happened("ea"));
}

// Of the same name, and even of the same path
int two_files() {
  copy(PLUGINS "libplugin.so", PLUGIN);
  void *first = dlopen(PLUGIN, RTLD_NOW);
  unlink(PLUGIN);
  copy(PLUGINS "libplugin.so", PLUGIN);
  void *second = dlopen(PLUGIN, RTLD_NOW);
  mkdir(DIR_PATH "other", 0755);
  copy(PLUGINS "libplugin.so", DIR_PATH "other/copy.so");
  void *third = dlopen(DIR_PATH "other/copy.so", RTLD_NOW);
  int result = first != NULL && second != NULL && third != NULL && happened("sss");
  result = result * 10 + (first != second && second != third && first != third);
  result = result * 10 + (next_value(first) == 42 && next_value(first) == 43 && next_value(second) == 42 && next_value(third) == 42);
  result = result * 10 + (has_path(third, DIR_PATH "other/copy.so") && dlclose(second) == 0 && happened("ea"));
  result = result * 10 + (next_value(first) == 44 && next_value(third) == 43);
  return result * 10 + (dlclose(first) == 0 && dlclose(third) == 0 && happened("eaea"));
}

int from_memory() {
  int fd = syscall(__NR_memfd_create, "unidbg", 0);
  append(PLUGINS "libplugin.so", fd);
  char path[40];
  sprintf(path, "/proc/self/fd/%d", fd);
  void *library = dlopen(path, RTLD_NOW);
  int result = library != NULL && happened("s") && next_value(library) == 42;
  close(fd);
  result = result * 10 + (next_value(library) == 43);
  return result * 10 + (dlclose(library) == 0 && happened("ea"));
}

static int is_mapped(void *address) {
  char vector[1];
  return mincore((void *) ((uintptr_t) address & -4096L), 4096, (void *) vector) == 0;
}

int unload() {
  void *plugin = dlopen(PLUGINS "libplugin.so", RTLD_NOW);
  void *user = dlopen(PLUGINS "libplugin_user.so", RTLD_NOW);
  int (*other)(void) = (int (*)(void)) dlsym(user, "next_value_of_other");
  int result = (plugin != NULL && user != NULL && happened("sS") && other() == 42 && next_value(plugin) == 43);
  result = result * 10 + (dlclose(plugin) == 0 && happened("") && other() == 44); // It still is needed
  Dl_info info;
  void *function = (void *) other;
  result = result * 10 + (dladdr(function, &info) != 0 && is_mapped(function));
  result = result * 10 + (dlclose(user) == 0 && happened("Eea"));
  return result * 10 + (dladdr(function, &info) == 0 && !is_mapped(function));
}

static int error_is(const char *expected) {
  const char *error = dlerror();
  return error != NULL && strcmp(error, expected) == 0 && dlerror() == NULL;
}

static int fails(const char *path, int flags, const char *expected) {
  return dlopen(path, flags) == NULL && error_is(expected);
}

static void make_file(const char *path, const char *text, int size) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  write(fd, text, strlen(text));
  ftruncate(fd, size);
  close(fd);
}

int errors() {
  int result = fails("libmissing.so", RTLD_NOW, "dlopen failed: library \"libmissing.so\" not found") && fails("/data/missing.so", RTLD_NOW, "dlopen failed: library \"/data/missing.so\" not found");
  make_file(DIR_PATH "small", "\177ELF", 10);
  result = result * 10 + fails(DIR_PATH "small", RTLD_NOW, "dlopen failed: \"" DIR_PATH "small\" is too small to be an ELF executable: only found 10 bytes");
  make_file(DIR_PATH "text", "no library", 100);
  result = result * 10 + fails(DIR_PATH "text", RTLD_NOW, "dlopen failed: \"" DIR_PATH "text\" has bad ELF magic");
#ifdef __LP64__
  make_file(DIR_PATH "bits", "\177ELF\1\1\1", 100);
  result = result * 10 + fails(DIR_PATH "bits", RTLD_NOW, "dlopen failed: \"" DIR_PATH "bits\" is 32-bit instead of 64-bit");
#else
  make_file(DIR_PATH "bits", "\177ELF\2\1\1", 100);
  result = result * 10 + fails(DIR_PATH "bits", RTLD_NOW, "dlopen failed: \"" DIR_PATH "bits\" is 64-bit instead of 32-bit");
#endif
  result = result * 10 + fails("libc.so", 0x8000, "dlopen failed: invalid flags to dlopen: 8000");
  void *libc = dlopen("libc.so", RTLD_NOW);
  return result * 10 + (dlsym(libc, "no_such_function") == NULL && error_is("undefined symbol: no_such_function") && dlclose(libc) == 0);
}

// Flags that are there since Android 5
int flags() {
  int result = dlopen(PLUGINS "libplugin.so", RTLD_NOW | RTLD_NOLOAD) == NULL && happened("") && dlerror() != NULL;
  void *plugin = dlopen(PLUGINS "libplugin.so", RTLD_NOW);
  void *again = dlopen(PLUGINS "libplugin.so", RTLD_NOW | RTLD_NOLOAD);
  result = result * 10 + (plugin != NULL && again == plugin && happened("s"));
  result = result * 10 + (dlclose(plugin) == 0 && happened("") && dlclose(plugin) == 0 && happened("ea"));
  plugin = dlopen(PLUGINS "libplugin.so", RTLD_NOW | RTLD_NODELETE);
  result = result * 10 + (dlclose(plugin) == 0 && happened("s") && next_value(plugin) == 42);
  plugin = dlopen(PLUGINS "libplugin_staying.so", RTLD_NOW); // one that asks for it itself
  return result * 10 + (dlclose(plugin) == 0 && happened("s") && next_value(plugin) == 42);
}

// In place of that of the C library
int atoi(const char *text) {
  return -1;
}

int symbols() {
  int (*next)(const char *) = (int (*)(const char *)) dlsym(RTLD_NEXT, "atoi");
  int result = next != NULL && next != atoi && next("12") == 12 && dlsym(RTLD_NEXT, "record_event") == NULL;
  result = result * 10 + (dlsym(RTLD_DEFAULT, "getpid") != NULL && dlsym(RTLD_DEFAULT, "no_such_function") == NULL);
  void *plugin = dlopen(PLUGINS "libplugin.so", RTLD_NOW);
  result = result * 10 + (dlsym(plugin, "getpid") != NULL); // of a library that it needs: since Android 5
  dlclose(plugin);
  return result;
}

int system_libraries() {
  void *libc = dlopen("libc.so", RTLD_NOW), *by_path = dlopen(SYSTEM_LIBRARIES "libc.so", RTLD_NOW);
  int result = libc != NULL && libc == by_path;
  void *zlib = dlopen(SYSTEM_LIBRARIES "libz.so", RTLD_NOW);
  const char *(*version)(void) = (const char *(*)(void)) dlsym(zlib, "zlibVersion");
  result = result * 10 + (zlib != NULL && version()[0] == '1' && dlopen("libz.so", RTLD_NOW) == zlib);
  int fd = open(SYSTEM_LIBRARIES "libz.so", O_RDONLY);
  char magic[4];
  result = result * 10 + (read(fd, magic, 4) == 4 && memcmp(magic, "\177ELF", 4) == 0);
  close(fd);
  return result * 10 + (open(SYSTEM_LIBRARIES "libz.so", O_RDWR) == -1 && errno == EROFS);
}

// The header has it for 32-bit code since Android 5 only
int dl_iterate_phdr(int (*callback)(struct dl_phdr_info *, size_t, void *), void *data);

struct found {
  int modules, nested, named;
  uintptr_t inside;
  const char *path;
};

static int count(struct dl_phdr_info *info, size_t size, void *data) {
  struct found *found = data;
  found->nested++;
  return found->nested == 3 ? 7 : 0;
}

static int look(struct dl_phdr_info *info, size_t size, void *data) {
  struct found *found = data;
  found->modules++;
  if (found->modules == 1) {
    struct found inner = {0};
    found->nested = dl_iterate_phdr(count, &inner) * 10 + inner.nested;
  }
  for (int i = 0; i < info->dlpi_phnum; i++) {
    const ElfW(Phdr) *header = &info->dlpi_phdr[i];
    if (header->p_type == PT_LOAD && found->inside - info->dlpi_addr - header->p_vaddr < header->p_memsz) {
      found->named = strcmp(info->dlpi_name, found->path) == 0;
    }
  }
  return 0;
}

int iterate() {
  void *plugin = dlopen(PLUGINS "libplugin.so", RTLD_NOW);
  struct found found = {.inside = (uintptr_t) dlsym(plugin, "next_value"), .path = PLUGINS "libplugin.so"};
  int result = dl_iterate_phdr(look, &found) == 0 && found.modules > 3;
  result = result * 10 + (found.nested == 73);
  dlclose(plugin);
  return result * 10 + found.named;
}

static int count_all(struct dl_phdr_info *info, size_t size, void *data) {
  ++*(int *) data;
  return 0;
}

// It keeps what the caller has in the registers that a function has to keep
int iterate_and_keep() {
#ifdef __aarch64__
  register long first __asm__("x19") = 0x1234, second __asm__("x20") = 0x5678;
#else
  register long first __asm__("r4") = 0x1234, second __asm__("r5") = 0x5678;
#endif
  int modules = 0;
  __asm__ volatile("" : "+r"(first), "+r"(second));
  dl_iterate_phdr(count_all, &modules);
  __asm__ volatile("" : "+r"(first), "+r"(second));
  return (modules > 3) * 100 + (first == 0x1234) * 10 + (second == 0x5678);
}

// Libraries of the app itself, which are in its APK: by name, as a needed library, and by the path they are unpacked to.
int of_app() {
  void *user = dlopen("libplugin_user.so", RTLD_NOW);
  int (*other)(void) = (int (*)(void)) dlsym(user, "next_value_of_other");
  int result = user != NULL && happened("sS") && other() == 42;
  Dl_info info;
  result = result * 10 + (dladdr((void *) other, &info) != 0 && strncmp(info.dli_fname, "/data/app/", 10) == 0);
  void *by_path = dlopen(info.dli_fname, RTLD_NOW);
  result = result * 10 + (by_path == user && happened(""));
  void *plugin = dlopen("libplugin.so", RTLD_NOW);
  result = result * 10 + (next_value(plugin) == 43 && dlclose(plugin) == 0);
  dlclose(by_path);
  return result * 10 + (dlclose(user) == 0 && happened("Eea"));
}

// The init functions of a library get those of the program since Android 8.
int init_arguments() {
  int result = has_arguments();
  argument_count = 0;
  void *plugin = dlopen(PLUGINS "libplugin.so", RTLD_NOW);
  result = result * 10 + has_arguments();
  dlclose(plugin);
  return result;
}

// What dl_phdr_info has since Android 11
struct more {
  void *symbol;
  unsigned long long adds, subs;
  size_t tls_module;
  void *tls_data;
};

static int look_for_more(struct dl_phdr_info *info, size_t size, void *data) {
  struct more *more = data;
  if (size != 64) {
    return 1;
  }
  unsigned long long *fields = (unsigned long long *) info;
  more->adds = fields[4];
  more->subs = fields[5];
  Dl_info of_plugin;
  if (dladdr(more->symbol, &of_plugin) != 0 && (ElfW(Addr)) of_plugin.dli_fbase == info->dlpi_addr) {
    more->tls_module = fields[6];
    more->tls_data = (void *) fields[7];
  }
  return 0;
}

int iterate_more() {
  void *plugin = dlopen(PLUGINS "libplugin.so", RTLD_NOW);
  struct more before = {.symbol = dlsym(plugin, "next_value")}, used = before, after = before;
  int result = dl_iterate_phdr(look_for_more, &before) == 0 && before.tls_module != 0 && before.tls_data == NULL;
  int *variable = dlsym(plugin, "plugin_variable");
  dl_iterate_phdr(look_for_more, &used);
  result = result * 10 + (*variable == 3 && used.tls_data != NULL && (size_t) variable - (size_t) used.tls_data < 64 && used.tls_module == before.tls_module);
  dlclose(plugin);
  dl_iterate_phdr(look_for_more, &after);
  return result * 10 + (after.adds == before.adds && after.subs == before.subs + 1);
}

// android/dlext.h, which is there since Android 5
typedef struct {
  uint64_t flags;
  void *reserved_addr;
  size_t reserved_size;
  int relro_fd;
  int library_fd;
  int64_t library_fd_offset;
  void *library_namespace;
} extended_info;

typedef void *(*extended_dlopen)(const char *, int, const extended_info *);

#define RESERVED_ADDRESS 1
#define RESERVED_ADDRESS_HINT 2
#define USE_LIBRARY_FD 0x10
#define USE_LIBRARY_FD_OFFSET 0x20
#define FORCE_LOAD 0x40

static int is_inside(void *library, char *memory, size_t size) {
  char *function = dlsym(library, "next_value");
  return function >= memory && function < memory + size;
}

int extended() {
  extended_dlopen open_extended = (extended_dlopen) dlsym(dlopen("libdl.so", RTLD_NOW), "android_dlopen_ext");
  extended_info info = {.flags = USE_LIBRARY_FD};
  info.library_fd = open(PLUGINS "libplugin.so", O_RDONLY);
  void *library = open_extended("any name", RTLD_NOW, &info);
  int result = library != NULL && happened("s") && dlopen(PLUGINS "libplugin.so", RTLD_NOW) == library;
  close(info.library_fd);

  info.library_fd = syscall(__NR_memfd_create, "container", 0);
  lseek(info.library_fd, 0x10000, SEEK_SET);
  append(PLUGINS "libplugin.so", info.library_fd);
  info.flags = USE_LIBRARY_FD | USE_LIBRARY_FD_OFFSET;
  info.library_fd_offset = 0x10000;
  void *inside = open_extended("inside", RTLD_NOW, &info);
  result = result * 10 + (inside != NULL && inside != library && happened("s") && next_value(inside) == 42 && dlclose(inside) == 0 && happened("ea"));
  info.library_fd_offset = 100;
  int unaligned = open_extended("inside", RTLD_NOW, &info) == NULL && strstr(dlerror(), "is not page-aligned: 100") != NULL;
  info.flags = USE_LIBRARY_FD_OFFSET;
  int without = open_extended("inside", RTLD_NOW, &info) == NULL && strstr(dlerror(), "invalid extended flag combination") != NULL;
  info.flags = 0x10000;
  result = result * 10 + (unaligned && without && open_extended("libc.so", RTLD_NOW, &info) == NULL && error_is("dlopen failed: invalid extended flags to android_dlopen_ext: 0x10000"));

  info.flags = FORCE_LOAD;
  void *forced = open_extended(PLUGINS "libplugin.so", RTLD_NOW, &info);
  result = result * 10 + (forced != NULL && forced != library && happened("s") && next_value(forced) == 42);

  size_t size = 0x100000;
  char *memory = mmap(NULL, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  info.flags = FORCE_LOAD | RESERVED_ADDRESS;
  info.reserved_addr = memory;
  info.reserved_size = size;
  void *reserved = open_extended(PLUGINS "libplugin.so", RTLD_NOW, &info);
  result = result * 10 + (reserved != NULL && is_inside(reserved, memory, size) && next_value(reserved) == 42);
  info.reserved_size = 0x1000;
  int refused = open_extended(PLUGINS "libplugin.so", RTLD_NOW, &info) == NULL && strstr(dlerror(), "reserved address space") != NULL;
  info.flags = FORCE_LOAD | RESERVED_ADDRESS_HINT;
  void *elsewhere = open_extended(PLUGINS "libplugin.so", RTLD_NOW, &info);
  result = result * 10 + (refused && elsewhere != NULL && !is_inside(elsewhere, memory, size));
  return result * 10 + (open_extended("libc.so", RTLD_NOW, NULL) == dlopen("libc.so", RTLD_NOW) && open_extended("libmissing.so", RTLD_NOW, NULL) == NULL && error_is("dlopen failed: library \"libmissing.so\" not found"));
}

#ifdef MAIN
int main() {
  setvbuf(stdout, NULL, _IOLBF, 0);
  printf("by_path %d\n", by_path());
  printf("two_files %d\n", two_files());
  printf("from_memory %d\n", from_memory());
  printf("unload %d\n", unload());
  printf("iterate %d\n", iterate());
  printf("iterate_and_keep %d\n", iterate_and_keep());
  printf("iterate_more %d\n", iterate_more());
  printf("init_arguments %d\n", init_arguments());
  printf("symbols %d\n", symbols());
  events[0] = 0;
  printf("flags %d\n", flags());
}
#endif
