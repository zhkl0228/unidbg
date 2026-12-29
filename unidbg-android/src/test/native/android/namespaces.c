// Libraries in namespaces of the linker, as the runtime of Java makes one for those of an app. Every function gives a number whose digits
// tell what worked; NamespacesTest expects what the linker of Android 16 does by its source.
#include <android/dlext.h>
#include <dlfcn.h>
#include <link.h>
#include <string.h>

typedef struct android_namespace_t *namespace_t;

namespace_t android_create_namespace(const char *name, const char *library_path, const char *default_path, unsigned long type, const char *permitted_path, namespace_t parent);
_Bool android_link_namespaces(namespace_t from, namespace_t to, const char *libraries);

#define ISOLATED 1
#define DIRECTORY "/data/local/plugins/"
#define SYSTEM "libc.so:libm.so:libdl.so"

static void *open_in(namespace_t space, const char *name, int flags) {
  android_dlextinfo info = {.flags = ANDROID_DLEXT_USE_NAMESPACE, .library_namespace = (struct android_namespace_t *) space};
  return android_dlopen_ext(name, RTLD_NOW | flags, &info);
}

static int fails(void *library, const char *message) {
  const char *error = dlerror();
  return library == NULL && error != NULL && strcmp(error, message) == 0;
}

static int call(void *library, const char *name) {
  int (*function)() = (int (*)()) dlsym(library, name);
  return function == NULL ? -1 : function();
}

static void *call_with(void *library, const char *name, const char *text) {
  return ((void *(*)(const char *)) dlsym(library, name))(text);
}

int only_of_the_system() {
  return 1;
}

// Two namespaces have libraries with the same names, that need each other
int separate() {
  namespace_t one = android_create_namespace("one", NULL, DIRECTORY "one", ISOLATED, NULL, NULL);
  namespace_t two = android_create_namespace("two", DIRECTORY "none:" DIRECTORY "two", NULL, ISOLATED, NULL, NULL);
  android_link_namespaces(one, NULL, SYSTEM);
  android_link_namespaces(two, NULL, SYSTEM);
  void *first = open_in(one, "libpart_user.so", 0), *second = open_in(two, "libpart_user.so", 0);
  int result = first != NULL && second != NULL && first != second && open_in(one, "libpart_user.so", 0) == first;
  result += 10 * (call(first, "call_part") == 1 && call(second, "call_part") == 2);
  result += 100 * fails(dlopen("libpart.so", RTLD_NOW), "dlopen failed: library \"libpart.so\" not found");
  void *part = call_with(first, "open_here", "libpart.so"); // where the caller is counts
  result += 1000 * (part != NULL && call(part, "part") == 1 && part == open_in(one, "libpart.so", RTLD_NOLOAD));
  result += 10000 * (call_with(first, "find_here", "part") == dlsym(part, "part") && call_with(first, "find_here", "only_of_the_system") == NULL);
  result += 100000 * (call_with(first, "find_here", "dlopen") != NULL && call_with(second, "find_here", "part") == dlsym(second, "part"));
  return result;
}

// What a namespace has of that of the system
int links() {
  namespace_t one = android_create_namespace("one", NULL, DIRECTORY "one", ISOLATED, NULL, NULL);
  int result = fails(open_in(one, "libz.so", 0), "dlopen failed: library \"libz.so\" not found");
  android_link_namespaces(one, NULL, "libz.so:" SYSTEM);
  void *library = open_in(one, "libz.so", 0);
  result += 10 * (library != NULL && library == dlopen("libz.so", RTLD_NOW));
  result += 100 * fails(open_in(one, "libcrypto.so", 0), "dlopen failed: library \"libcrypto.so\" not found");
  namespace_t two = android_create_namespace("two", NULL, DIRECTORY "two", ISOLATED, NULL, NULL);
  android_link_namespaces(two, NULL, SYSTEM);
  android_link_namespaces(two, one, "libpart.so");
  void *part = open_in(two, "libpart.so", 0); // its own goes first
  result += 1000 * (part != NULL && call(part, "part") == 2);
  namespace_t none = android_create_namespace("none", NULL, NULL, ISOLATED, NULL, NULL);
  android_link_namespaces(none, one, "libpart.so");
  part = open_in(none, "libpart.so", 0);
  result += 10000 * (part != NULL && call(part, "part") == 1 && part == open_in(one, "libpart.so", 0));
  return result;
}

// Which files a namespace may load
int paths() {
  namespace_t one = android_create_namespace("one", NULL, DIRECTORY "one", ISOLATED, NULL, NULL);
  android_link_namespaces(one, NULL, SYSTEM);
  int result = open_in(one, DIRECTORY "one/libpart.so", 0) != NULL && open_in(one, "libpart.so", 0) == open_in(one, DIRECTORY "one/libpart.so", 0);
  Dl_info info;
  dladdr((void *) paths, &info);
  char message[256] = "dlopen failed: library \"" DIRECTORY "two/libpart.so\" needed or dlopened by \"";
  strcat(message, info.dli_fname);
  strcat(message, "\" is not accessible for the namespace \"one\"");
  result += 10 * fails(open_in(one, DIRECTORY "two/libpart.so", 0), message);
  namespace_t permitted = android_create_namespace("permitted", NULL, DIRECTORY "one", ISOLATED, "/data/local:/mnt/expand", NULL);
  android_link_namespaces(permitted, NULL, SYSTEM);
  void *part = open_in(permitted, DIRECTORY "two/libpart.so", 0);
  result += 100 * (part != NULL && call(part, "part") == 2);
  namespace_t open = android_create_namespace("open", NULL, NULL, 0, NULL, NULL); // not isolated
  android_link_namespaces(open, NULL, SYSTEM);
  part = open_in(open, DIRECTORY "two/libpart.so", 0);
  result += 1000 * (part != NULL && call(part, "part") == 2);
  return result;
}

static int count(struct dl_phdr_info *info, size_t size, void *data) {
  *(int *) data += strstr(info->dlpi_name, "libpart") != NULL;
  return 0;
}

// Without one of the libraries that it needs a library is not there, nor are the others that were loaded for it
int missing() {
  namespace_t one = android_create_namespace("one", NULL, DIRECTORY "one", ISOLATED, NULL, NULL);
  int result = fails(open_in(one, "libpart_user.so", 0), "dlopen failed: library \"libc.so\" not found: needed by " DIRECTORY "one/libpart.so in namespace one");
  android_link_namespaces(one, NULL, "libc.so:libm.so");
  result += 10 * fails(open_in(one, "libpart_user.so", 0), "dlopen failed: library \"libdl.so\" not found: needed by " DIRECTORY "one/libpart.so in namespace one");
  int libraries = 0;
  dl_iterate_phdr(count, &libraries);
  result += 100 * (libraries == 0);
  android_link_namespaces(one, NULL, "libdl.so");
  void *user = open_in(one, "libpart_user.so", 0);
  result += 1000 * (user != NULL && call(user, "call_part") == 1 && dlclose(user) == 0);
  libraries = 0;
  dl_iterate_phdr(count, &libraries);
  result += 10000 * (libraries == 0);
  return result;
}
