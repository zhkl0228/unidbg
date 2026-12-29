// What the scripts in src/test/resources/frida hook. The functions that they replace are called as they are written here.
#include <pthread.h>
#include <string.h>

#define HOOKED __attribute__((noinline, optnone))

static volatile int initialized;

HOOKED int check(int value) {
  return value * 3;
}

__attribute__((constructor)) static void initialize() {
  initialized = check(7);
}

int get_initialized() {
  return initialized;
}

HOOKED int add(int a, int b) {
  return a + b;
}

int call_add(int a, int b) {
  return add(a, b);
}

static void *add_one(void *arg) {
  return (void *) (long) add((int) (long) arg, 1);
}

int add_in_thread(int a) {
  pthread_t thread;
  void *result;
  pthread_create(&thread, NULL, add_one, (void *) (long) a);
  pthread_join(thread, &result);
  return (int) (long) result;
}

HOOKED int is_licensed(const char *key) {
  return strcmp(key, "secret") == 0;
}

int try_license(const char *key) {
  return is_licensed(key) ? 1 : 0;
}

static volatile int unknown = -1; // which the compiler does not know that it stays

HOOKED int count_failures() {
  return unknown;
}

int get_failures() {
  return count_failures();
}
