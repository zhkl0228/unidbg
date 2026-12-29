// Looks at the files of the app where the system installs it, and loads libraries of them. Every function gives a number
// whose digits tell what worked; InstalledAppTest expects what an app sees on a device, and what the linker does by its source.
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>

#define APP "/data/app/com.github.unidbg.noresources-1/"
#define BASE APP "base.apk"
#ifdef __LP64__
#define ABI "arm64-v8a"
#define LIBRARIES APP "lib/arm64/"
#else
#define ABI "armeabi-v7a"
#define LIBRARIES APP "lib/arm/"
#endif

static int starts_with(const char *path, const char *magic) {
  char buffer[4] = {0};
  int fd = open(path, O_RDONLY);
  long size = read(fd, buffer, strlen(magic));
  close(fd);
  return size == (long) strlen(magic) && memcmp(buffer, magic, size) == 0;
}

static int fails(const char *path, int flags, int expected) {
  errno = 0;
  return open(path, flags) == -1 && errno == expected;
}

// Counts the names of a list that are in a directory, or gives -1 when it has another one.
static int count(const char *path, const char *names) {
  DIR *dir = opendir(path);
  int found = 0;
  for (struct dirent *entry; dir != NULL && (entry = readdir(dir)) != NULL;) {
    if (entry->d_name[0] == '.') {
      continue;
    }
    char name[80];
    snprintf(name, sizeof(name), " %s ", entry->d_name);
    if (strstr(names, name) == NULL) {
      closedir(dir);
      return -1;
    }
    found++;
  }
  if (dir != NULL) {
    closedir(dir);
  }
  return found;
}

int files() {
  struct stat status;
  int result = stat(BASE, &status) == 0 && S_ISREG(status.st_mode) && status.st_size > 0 && starts_with(BASE, "PK");
  int fd = open(BASE, O_RDONLY);
  void *end = mmap(NULL, status.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  result += 10 * (end != MAP_FAILED && memmem(end, status.st_size, "PK\5\6", 4) != NULL);
  close(fd);
  result += 100 * (fails(BASE, O_RDWR, EACCES) && fails(LIBRARIES "libinstalled_app.so", O_WRONLY | O_TRUNC, EACCES) && access(BASE, R_OK) == 0 && access(BASE, W_OK) == -1 && errno == EACCES);
  result += 1000 * (fails(APP "split_other.apk", O_RDONLY, ENOENT) && fails(LIBRARIES "libother.so", O_RDONLY, ENOENT));
  result += 10000 * (starts_with(LIBRARIES "libinstalled_app.so", "\177ELF") && starts_with(LIBRARIES "libinit_steps.so", "\177ELF"));
  return result;
}

int directories() {
  int result = count(APP, " base.apk split_config.apk lib ") == 3;
  result += 10 * (count(APP "lib", " arm arm64 ") == 1);
  result += 100 * (count(LIBRARIES, " libinstalled_app.so libsymbol_versions.so libinit_steps.so libprocess_files.so ") == 4);
  result += 1000 * starts_with(APP "split_config.apk", "PK");
  struct stat status;
  result += 10000 * (stat(APP "lib", &status) == 0 && S_ISDIR(status.st_mode));
  return result;
}

// Whether the memory of a function is of the file by /proc/self/maps.
static int is_mapped_from(const void *address, const char *path) {
  FILE *maps = fopen("/proc/self/maps", "r");
  char line[400];
  int result = 0;
  while (fgets(line, sizeof(line), maps) != NULL) {
    unsigned long start, end;
    if (sscanf(line, "%lx-%lx", &start, &end) == 2 && (unsigned long) address >= start && (unsigned long) address < end) {
      line[strcspn(line, "\n")] = 0;
      char *name = strchr(line, '/');
      result = name != NULL && strcmp(name, path) == 0;
    }
  }
  fclose(maps);
  return result;
}

// The split has the library as it is, at the start of a page.
int from_archive() {
#define STORED APP "split_config.apk!/lib/" ABI "/libsymbol_versions.so"
  void *library = dlopen(STORED, RTLD_NOW);
  int (*function)() = library == NULL ? NULL : (int (*)()) dlsym(library, "without_version");
  int result = function != NULL && function() == 3;
  Dl_info info;
  result += 10 * (function != NULL && dladdr((void *) function, &info) != 0 && strcmp(info.dli_fname, STORED) == 0);
  result += 100 * is_mapped_from((void *) function, APP "split_config.apk");
  result += 1000 * (library != NULL && dlopen(STORED, RTLD_NOW) == library);
  result += 10000 * (dlopen(APP "split_config.apk!/lib/" ABI "/libother.so", RTLD_NOW) == NULL);
  return result;
}

int init_steps() {
  void *library = dlopen("libinit_steps.so", RTLD_NOW);
  int (*get_steps)() = library == NULL ? NULL : (int (*)()) dlsym(library, "get_steps");
  return get_steps == NULL ? -1 : get_steps();
}

typedef void *(*dlvsym_function)(void *, const char *, const char *);

int symbol_versions() {
  dlvsym_function find = (dlvsym_function) dlsym(RTLD_DEFAULT, "dlvsym");
  void *library = dlopen("libsymbol_versions.so", RTLD_NOW);
  if (find == NULL || library == NULL) {
    return -1;
  }
#define CALL(pointer) ({ int (*function)() = (int (*)()) (pointer); function == NULL ? 0 : function(); })
  int result = CALL(find(library, "answer", "V_1")) == 1;
  result += 10 * (CALL(find(library, "answer", "V_2")) == 2);
  result += 100 * (CALL(dlsym(library, "answer")) == 2);
  dlerror();
  result += 1000 * (find(library, "answer", "V_3") == NULL && strstr(dlerror(), "undefined symbol: answer, version V_3") != NULL);
  result += 10000 * (CALL(find(library, "without_version", "V_3")) == 3 && find(library, "without_version", "V_1") == NULL);
  result += 100000 * (find(RTLD_DEFAULT, "malloc", "LIBC") == dlsym(RTLD_DEFAULT, "malloc") && find(RTLD_DEFAULT, "malloc", "V_1") == NULL);
  return result;
}
