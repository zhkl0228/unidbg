#include <dlfcn.h>

int part();

int call_part() {
  return part();
}

void *open_here(const char *name) {
  return dlopen(name, RTLD_NOW);
}

void *find_here(const char *symbol) {
  return dlsym(RTLD_DEFAULT, symbol);
}
