#include <dlfcn.h>

// No library defines it: the test registers it in libc.so
extern int added_function(int value);

// Declared for android-24 and later only
extern void *dlvsym(void *handle, const char *name, const char *version);

int call_added_function(int value) {
  return added_function(value);
}

void *find_symbol(void *handle, const char *name) {
  return dlsym(handle, name);
}

void *find_symbol_version(void *handle, const char *name, const char *version) {
  return dlvsym(handle, name, version);
}
