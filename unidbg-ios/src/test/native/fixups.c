// What the loader fixes up in a library, and what the library exports: see FixupsTest
#include <pthread.h>
#include <string.h>

#define API __attribute__((visibility("default")))

typedef int (*function)(int);

// The same name as the function that fixups_static.c exports
static __attribute__((noinline)) int same_name(int a) { return a + 100; }

API int call_static(int a) { return same_name(a); }

// Rebases, on two pages, with a tag in the top byte of the last one
struct entry { function f; const char *name; char pad[0x4000]; };
API struct entry entries[2] = { { same_name, "zero" }, { call_static, "one" } };
static char data[4] = { 1, 2, 3, 4 };
API char *tagged = data + 0x5a00000000000000LL;

// Binds, with an addend below and above the symbol: too much for a pointer, so the imports hold the addends
extern int daylight;
API size_t (*bound)(const char *) = strlen;
API char *below = (char *) &daylight - 8;
API char *above = (char *) &daylight + 0x1234;

// A function that is only called with its address decoded: a hook of it has to keep the addend
#define KEY 0x6601155
API char *encoded = (char *) &strlen - KEY;
API int calls_encoded(void) {
  return ((size_t (*)(const char *)) (*(char *volatile *) &encoded + KEY))("hooked");
}

API int rebases(void) {
  return entries[0].f(1) == 101 && entries[1].f(2) == 102 && strcmp(entries[1].name, "one") == 0
      && (unsigned long) tagged - (unsigned long) data == 0x5a00000000000000UL;
}

API int binds(void) {
  return bound("four") == 4 && (char *) &daylight - below == 8 && above - (char *) &daylight == 0x1234;
}

// Bound to this image, as it is linked with -interposable
API int exported(int a) { return a + 1; }
API function self = exported;
API int binds_self(void) { return self(1) == 2; }

// Of fixups_provider.c, which this is not linked with
extern int provided(int);
API int calls_provided(void) { return provided(1); }

// The resolver picks the function when the symbol is bound
__asm__(
  ".text\n"
  ".globl _picked\n"
  ".p2align 2\n"
  "_picked:\n"
  ".symbol_resolver _picked\n"
  "  adrp x0, _picked_function@PAGE\n"
  "  add x0, x0, _picked_function@PAGEOFF\n"
  "  ret\n"
  ".p2align 2\n"
  "_picked_function:\n"
  "  mov w0, #77\n"
  "  ret\n"
);

static _Thread_local int initialized = 5;
static _Thread_local int zeroed;

static void *thread(void *arg) {
  initialized += 10;
  zeroed += 2;
  return (void *) (long) (initialized * 100 + zeroed);
}

// Of this thread, and above it of another
API long thread_locals(void) {
  initialized++;
  zeroed += 3;
  pthread_t id;
  void *other;
  pthread_create(&id, NULL, thread, NULL);
  pthread_join(id, &other);
  return (long) other * 10000 + initialized * 100 + zeroed;
}
