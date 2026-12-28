#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <objc/runtime.h>
#include <pthread.h>

// A library that the program loads itself, for DlopenTest. build_dlopen.sh makes three of this: libdlopen_inner.dylib (INNER),
// libdlopen_outer.dylib (OUTER), which needs the inner one, and libdlopen.dylib with the tests, that load the outer one. Two more
// need each other: libdlopen_ring1.dylib and libdlopen_ring2.dylib (RING).
// A function returns 0, or the line of what was wrong.

@interface Inner : NSObject
+ (NSString *)name;
@end

@interface Outer : Inner
@end

@interface NSString (Inner)
- (NSString *)inner;
@end

typedef void (*note_t)(const char *event);

static inline void note(const char *event) {
  ((note_t) dlsym(RTLD_DEFAULT, "dlopen_note"))(event);
}

#if defined(INNER)

@implementation Inner
+ (void)load {
  note("inner load");
}
+ (void)initialize {
  note(class_getName(self)); // of each class before it is used first
}
+ (NSString *)name {
  return NSStringFromClass(self);
}
@end

@implementation NSString (Inner)
- (NSString *)inner {
  return [@"inner " stringByAppendingString:self];
}
@end

__attribute__((constructor)) static void first(void) {
  note("inner first");
}

__attribute__((constructor)) static void second(void) {
  note("inner second");
}

#elif defined(RING)

#define NAME(prefix, number) prefix##number
#define COUNT(number) NAME(count, number)

int COUNT(1)(int n);
int COUNT(2)(int n);

int COUNT(RING)(int n) {
  return n ? (RING == 1 ? COUNT(2) : COUNT(1))(n - 1) + 1 : 0;
}

__attribute__((constructor)) static void first(void) {
  note(RING == 1 ? "ring 1" : "ring 2");
}

#elif defined(OUTER)

@implementation Outer
+ (void)load {
  note("outer load");
}
@end

__attribute__((constructor)) static void first(void) {
  note("outer first");
}

__attribute__((constructor)) static void second(void) {
  note([[@"x" inner] isEqualToString:@"inner x"] && [[Outer name] isEqualToString:@"Outer"] ? "outer second" : "outer without classes");
}

#else

#include "io_test.h"

static char events[1024];

__attribute__((visibility("default"))) void dlopen_note(const char *event) {
  strlcat(events, event, sizeof events);
  strlcat(events, ", ", sizeof events);
}

static void imageAdded(const struct mach_header *header, intptr_t slide) {
  Dl_info info;
  if (dladdr(header, &info) && strstr(info.dli_fname, "libdlopen_")) {
    note(strstr(info.dli_fname, "inner") ? "inner added" : "outer added");
    if (objc_getClass("Outer")) {
      note("outer known");
    }
  }
}

#define ORDER "outer added, inner added, inner load, inner first, inner second, outer load, outer first, Inner, Outer, outer second, "

// What is done for the images that a dlopen() adds, and in which order
API int dlopen_order(void) {
  _dyld_register_func_for_add_image(imageAdded);
  CHECK(!events[0] && !objc_getClass("Inner"));
  void *outer = dlopen("libdlopen_outer.dylib", RTLD_NOW);
  CHECK(outer);
  CHECK(!strcmp(events, ORDER));
  // nothing is done a second time
  CHECK(dlopen("libdlopen_outer.dylib", RTLD_LAZY) == outer);
  CHECK(dlopen("libdlopen_inner.dylib", RTLD_LAZY));
  CHECK(!strcmp(events, ORDER));
  return 0;
}

// A library that needs others in several ways, whose own function (in init_order.m) looks at the order
API int dlopen_init_order(void) {
  void *library = dlopen("libinit_order.dylib", RTLD_NOW);
  CHECK(library);
  int (*init_order)(void) = dlsym(library, "init_order");
  CHECK(init_order && init_order() == 0);
  return 0;
}

// An initializer may change which ones come after it
API int dlopen_init_steps(void) {
  void *library = dlopen("libinit_steps.dylib", RTLD_NOW);
  CHECK(library);
  int (*get_steps)(void) = dlsym(library, "get_steps");
  CHECK(get_steps && get_steps() == 123);
  return 0;
}

// What went wrong is told once, for names of any length as well
API int dlopen_errors(void) {
  char name[400] = "/unidbg/";
  memset(name + strlen(name), 'x', 300);
  dlerror();
  CHECK(!dlopen(name, RTLD_NOW));
  const char *error = dlerror();
  CHECK(error && strstr(error, "/unidbg/xxx") && !dlerror());
  CHECK(!dlsym(RTLD_DEFAULT, name));
  error = dlerror();
  CHECK(error && strstr(error, "/unidbg/xxx") && !dlerror());
  CHECK(!dlopen("/unidbg/none.dylib", RTLD_NOW) && (error = dlerror()) && strstr(error, "/unidbg/none.dylib"));
  CHECK(dlsym(RTLD_DEFAULT, "strlen") && !dlerror());
  return 0;
}

static void *load(void *path) {
  return dlopen(path, RTLD_NOW);
}

// Only asks for a library, without loading it
API int dlopen_noload(void) {
  CHECK(!dlopen("libdlopen_inner.dylib", RTLD_LAZY | RTLD_NOLOAD));
  const char *error = dlerror();
  CHECK(error && strstr(error, "libdlopen_inner.dylib"));
  CHECK(!events[0] && !objc_getClass("Inner"));
  void *inner = dlopen("libdlopen_inner.dylib", RTLD_LAZY);
  CHECK(inner && dlopen("libdlopen_inner.dylib", RTLD_LAZY | RTLD_NOLOAD) == inner);
  NSBundle *bundle = [NSBundle bundleWithPath:@"/System/Library/Frameworks/LocalAuthentication.framework"];
  CHECK(bundle);
  CHECK(!objc_getClass("LAContext"));
  CHECK(!bundle.loaded);
  CHECK([bundle load]);
  CHECK(bundle.loaded);
  CHECK(objc_getClass("LAContext"));
  return 0;
}

// Two libraries that need each other
API int dlopen_ring(void) {
  void *ring = dlopen("libdlopen_ring1.dylib", RTLD_NOW);
  CHECK(ring);
  int (*count)(int) = dlsym(ring, "count1");
  CHECK(count && count(5) == 5);
  CHECK(!strcmp(events, "ring 2, ring 1, "));
  return 0;
}

// The same on another thread; then the classes are there for everyone
API int dlopen_thread(void) {
  pthread_t thread;
  void *outer;
  CHECK(!pthread_create(&thread, NULL, load, "libdlopen_outer.dylib") && !pthread_join(thread, &outer) && outer);
  Class Outer = NSClassFromString(@"Outer");
  CHECK(Outer && [Outer superclass] == NSClassFromString(@"Inner"));
  CHECK([[Outer performSelector:@selector(name)] isEqualToString:@"Outer"]);
  CHECK([[@"y" performSelector:@selector(inner)] isEqualToString:@"inner y"]);
  CHECK(class_getImageName(Outer) && strstr(class_getImageName(Outer), "libdlopen_outer.dylib"));
  return 0;
}

#endif
