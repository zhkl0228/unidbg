#import <Foundation/Foundation.h>

// The order in which images are initialized, for InitOrderTest. build_init_order.sh makes these of it:
// - libinit_order.dylib and the program init_order (MAIN), which need the next one, and the one after that, the library as an upward one
// - init_order/libinit_order_needed.dylib (NEEDED)
// - init_order/libinit_order_upward.dylib (UPWARD), which links the next one upward
// - init_order/inner/libinit_order_inner.dylib (INNER)
// - libinit_order_unbound.dylib (UNBOUND), with a symbol that is nowhere
// Each finds the others by an @rpath, and the first two use weak symbols that do not exist.

extern char init_events[256];

#if defined(NEEDED)
#define NAME needed
char init_events[256];
#elif defined(UPWARD)
#define NAME upward
#elif defined(INNER)
#define NAME inner
#elif defined(UNBOUND)
#define NAME unbound
char init_events[256];
#else
#define NAME main
#endif

#define STRING_(name) #name
#define STRING(name) STRING_(name)
#define CONCAT_(a, b) a ## b
#define CONCAT(a, b) CONCAT_(a, b)

@interface CONCAT(Init_, NAME) : NSObject
@end

@implementation CONCAT(Init_, NAME)
+ (void)load {
  strcat(init_events, STRING(NAME) " load, ");
}
@end

__attribute__((constructor)) static void initialize(void) {
  strcat(init_events, STRING(NAME) ", ");
}

#if defined(NEEDED)

extern void init_order_missing(void) __attribute__((weak_import)); // no library has it

__attribute__((visibility("default"))) void *init_order_get_missing(void) {
  return init_order_missing;
}

#elif defined(UPWARD)

extern int init_order_inner(void);

int init_order_upward(void) {
  return init_order_inner() + 1;
}

#elif defined(INNER)

int init_order_inner(void) {
  return 41;
}

#elif defined(UNBOUND)

extern void init_order_nowhere(void);

void *init_order_get_nowhere(void) { // its address is not bound lazily, as a call would be
  return init_order_nowhere;
}

const char *init_order_events(void) {
  return init_events;
}

#else

#include "io_test.h"

extern void init_order_absent(void) __attribute__((weak_import)); // of a library that is not there
extern void *init_order_get_missing(void);
extern int init_order_upward(void);

API const char *init_order_events(void) {
  return init_events;
}

#if defined(PROGRAM) // the linker takes no upward libraries for one
#define ORDER "needed load, needed, upward load, upward, main load, main, inner load, inner, "
#else
#define ORDER "needed load, needed, main load, main, upward load, upward, inner load, inner, "
#endif

API int init_order(void) {
  CHECK(!strcmp(init_events, ORDER));
  return 0;
}

API int init_order_weak(void) {
  CHECK(!init_order_absent && !init_order_get_missing());
  return 0;
}

API int init_order_linked_upward(void) {
  CHECK(init_order_upward() == 42);
  return 0;
}

int main(void) {
  puts(init_events);
  return init_order() || init_order_weak() || init_order_linked_upward();
}

#endif
