// What a process finds of its linker and of the libraries in the memory of that, as debuggers and Frida look for them. Every function
// gives a number whose digits tell what worked; LinkerTest expects what the linker of Android 16 has by its source.
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/auxv.h>
#include <sys/wait.h>

#define LINKER "/system/bin/linker64"
#define LINKER_FILE "/apex/com.android.runtime/bin/linker64"
#define PROGRAM "/system/bin/app_process64"
#define PLUGIN "/data/local/plugins/libpart.so"

// Of ld-android.so, whose functions get the caller
void *__loader_dlopen(const char *name, int flags, const void *caller);
void *__loader_dlsym(void *library, const char *name, const void *caller);
void *__loader_dlvsym(void *library, const char *name, const char *version, const void *caller);
int __loader_dlclose(void *library);

static int is_mapped_from(unsigned long address, const char *path) {
  FILE *maps = fopen("/proc/self/maps", "r");
  char line[400];
  int result = 0;
  while (fgets(line, sizeof(line), maps) != NULL) {
    unsigned long start, end;
    if (sscanf(line, "%lx-%lx", &start, &end) == 2 && address >= start && address < end) {
      line[strcspn(line, "\n")] = 0;
      char *name = strchr(line, '/');
      result = name != NULL && strcmp(name, path) == 0;
    }
  }
  fclose(maps);
  return result;
}

static int is_elf(unsigned long address) {
  return address != 0 && memcmp((void *) address, ELFMAG, SELFMAG) == 0;
}

static unsigned long get_auxiliary(unsigned long type) {
  unsigned long entry[2] = {0, 0}, value = 0;
  FILE *file = fopen("/proc/self/auxv", "r");
  while (fread(entry, sizeof(entry), 1, file) == 1 && entry[0] != AT_NULL) {
    if (entry[0] == type) {
      value = entry[1];
    }
  }
  fclose(file);
  return value;
}

static struct r_debug *find_debugger() {
  ElfW(Phdr) *headers = (ElfW(Phdr) *) getauxval(AT_PHDR);
  unsigned long base = (unsigned long) headers - sizeof(ElfW(Ehdr));
  for (unsigned long i = 0; i < getauxval(AT_PHNUM); i++) {
    if (headers[i].p_type == PT_DYNAMIC) {
      for (ElfW(Dyn) *entry = (ElfW(Dyn) *) (base + headers[i].p_vaddr); entry->d_tag != DT_NULL; entry++) {
        if (entry->d_tag == DT_DEBUG) {
          return (struct r_debug *) entry->d_un.d_ptr;
        }
      }
    }
  }
  return NULL;
}

// The files that a system process has: the program, and its linker
int system_programs() {
  unsigned long linker = getauxval(AT_BASE), headers = getauxval(AT_PHDR);
  int result = is_elf(linker) && is_mapped_from(linker, LINKER_FILE);
  char path[100] = "";
  result = result * 10 + (readlink(LINKER, path, sizeof(path)) == strlen(LINKER_FILE) && strcmp(path, LINKER_FILE) == 0 && access(LINKER_FILE, R_OK) == 0);
  result = result * 10 + (is_elf(headers - sizeof(ElfW(Ehdr))) && is_mapped_from(headers, PROGRAM));
  result = result * 10 + (get_auxiliary(AT_BASE) == linker && get_auxiliary(AT_PHDR) == headers);
  return result * 10 + (strcmp((char *) getauxval(AT_EXECFN), PROGRAM) == 0);
}

static struct link_map *find(struct link_map *map, const char *end) {
  size_t length = strlen(end);
  for (; map != NULL; map = map->l_next) {
    size_t size = strlen(map->l_name);
    if (size >= length && strcmp(map->l_name + size - length, end) == 0) {
      return map;
    }
  }
  return NULL;
}

static int count(struct link_map *map) {
  int count = 0;
  for (struct link_map *last = NULL; map != NULL; last = map, map = map->l_next) {
    if (map->l_prev != last) {
      return -1;
    }
    count++;
  }
  return count;
}

static const char *get_library_name(struct link_map *map) {
  unsigned long strings = 0, name = 0;
  for (ElfW(Dyn) *entry = map->l_ld; entry->d_tag != DT_NULL; entry++) {
    if (entry->d_tag == DT_STRTAB) {
      strings = map->l_addr + entry->d_un.d_ptr;
    } else if (entry->d_tag == DT_SONAME) {
      name = entry->d_un.d_val;
    }
  }
  return (const char *) strings + name;
}

// The list for debuggers, which has the program first
int debugger_list() {
  struct r_debug *debugger = find_debugger();
  int result = debugger != NULL && debugger->r_version == 1 && debugger->r_state == RT_CONSISTENT && debugger->r_brk != 0;
  struct link_map *first = debugger->r_map, *linker = find(first, LINKER);
  result = result * 10 + (find(first, PROGRAM) == first && linker == first->l_next && linker->l_addr == getauxval(AT_BASE) && find(first, "/liblinker.so") != NULL);
  int libraries = count(first);
  void *plugin = dlopen(PLUGIN, RTLD_NOW);
  struct link_map *added = find(first, PLUGIN);
  Dl_info info;
  result = result * 10 + (libraries > 4 && count(first) == libraries + 1 && added != NULL && added->l_next == NULL && dladdr(dlsym(plugin, "part"), &info) != 0 && added->l_addr == (unsigned long) info.dli_fbase);
  result = result * 10 + (strcmp(get_library_name(added), "libpart.so") == 0);
  dlclose(plugin);
  result = result * 10 + (count(first) == libraries && find(first, PLUGIN) == NULL);
  for (int i = 0; i < 300; i++) { // more than fit in what is mapped at once, were the memory not used again
    dlclose(dlopen(PLUGIN, RTLD_NOW));
  }
  return result * 10 + (count(first) == libraries);
}

struct found {
  int linker, program, others;
};

static int look(struct dl_phdr_info *info, size_t size, void *data) {
  struct found *found = data;
  if (strcmp(info->dlpi_name, LINKER) == 0) {
    found->linker += info->dlpi_addr == getauxval(AT_BASE);
  } else if (strcmp(info->dlpi_name, PROGRAM) == 0) {
    found->program++;
  } else {
    found->others++;
  }
  return size < 32;
}

int iterate_linker() {
  struct found found = {0, 0, 0};
  dl_iterate_phdr(look, &found);
  return (found.linker == 1) * 100 + (found.program == 1) * 10 + (found.others > 2);
}

static int fails(void *result, const char *part) {
  const char *error = dlerror();
  return result == NULL && error != NULL && strstr(error, part) != NULL;
}

// The functions behind those of libdl.so
int linker_functions() {
  void *plugin = __loader_dlopen(PLUGIN, RTLD_NOW, (void *) linker_functions);
  int result = plugin != NULL && plugin == dlopen(PLUGIN, RTLD_NOW);
  result = result * 10 + (__loader_dlsym(plugin, "part", (void *) linker_functions) == dlsym(plugin, "part") && dlsym(plugin, "part") != NULL);
  result = result * 10 + (__loader_dlvsym(plugin, "part", NULL, (void *) linker_functions) == dlsym(plugin, "part"));
  result = result * 10 + fails(__loader_dlsym(plugin, "missing", (void *) linker_functions), "undefined symbol: missing");
  result = result * 10 + fails(__loader_dlopen("libmissing.so", RTLD_NOW, (void *) linker_functions), "\"libmissing.so\" not found");
  return result * 10 + (__loader_dlclose(plugin) == 0 && dlclose(plugin) == 0 && dlopen(PLUGIN, RTLD_NOW | RTLD_NOLOAD) == NULL);
}

// A child has a list of its own
int list_of_child() {
  struct link_map *first = find_debugger()->r_map;
  int libraries = count(first), status = 0;
  pid_t child = fork();
  if (child == 0) {
    dlopen(PLUGIN, RTLD_NOW);
    _exit(count(first) == libraries + 1 ? 7 : 8);
  }
  waitpid(child, &status, 0);
  return (WIFEXITED(status) && WEXITSTATUS(status) == 7) * 10 + (count(first) == libraries);
}
