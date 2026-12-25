// Thread local variables of ELF, and functions that a resolver picks (STT_GNU_IFUNC). Every function gives a number whose
// digits tell what happened; ThreadLocalsTest expects what Linux gives, for which this file is compiled with -DMAIN and run.
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "thread_locals.h"

static int target = 9;

__thread int variable = 5;
static __thread int hidden = 6;
static __thread int zero;
static __thread int *pointer = &target;
static __thread char aligned[100] __attribute__((aligned(64)));
extern __thread int missing __attribute__((weak));

static int in_thread(void *(*start)(void *)) {
  pthread_t thread;
  void *result;
  pthread_create(&thread, NULL, start, NULL);
  pthread_join(thread, &result);
  return (int) (intptr_t) result;
}

int values() {
  int result = variable == 5 && hidden == 6 && zero == 0;
  result = result * 10 + (pointer == &target && *pointer == 9);
  result = result * 10 + ((uintptr_t) aligned % 64 == 0 && aligned[0] == 0 && aligned[99] == 0);
  variable = 50;
  hidden++;
  zero--;
  return result * 10 + (variable == 50 && hidden == 7 && zero == -1);
}

static void *change(void *arg) {
  int result = variable == 5 && hidden == 6 && zero == 0 && *pointer == 9;
  variable = 500;
  hidden = 600;
  zero = 700;
  pointer = NULL;
  result = result * 10 + (variable == 500 && hidden == 600 && zero == 700 && dlsym(RTLD_DEFAULT, "variable") == &variable);
  return (void *) (intptr_t) result;
}

// Each thread has its own, also the one that gets the memory of another.
int threads() {
  variable = 1;
  hidden = 2;
  zero = 3;
  int result = in_thread(change);
  result = result * 100 + in_thread(change);
  return result * 10 + (variable == 1 && hidden == 2 && zero == 3 && *pointer == 9);
}

static void *of_thread(void *arg) {
  return (void *) (intptr_t) (needed_variable == 7 && needed_zero == 0 && needed_variable_address() == &needed_variable);
}

int of_another_library() {
  int result = needed_variable == 7 && needed_variable_address() == &needed_variable;
  needed_variable = 8;
  needed_zero = 9;
  result = result * 10 + (*needed_variable_address() == 8 && dlsym(RTLD_DEFAULT, "needed_zero") == &needed_zero);
  return result * 10 + in_thread(of_thread);
}

#ifdef MAIN
#define LIBRARY "libz.so.1"
#else
#define LIBRARY "libz.so"
#endif

static void *load(void *arg) {
  int *address = &variable;
  variable = 77;
  void *library = dlopen(LIBRARY, RTLD_NOW);
  return (void *) (intptr_t) ((library != NULL) * 10 + (&variable == address && variable == 77));
}

int library_of_thread() {
  variable = 5;
  return in_thread(load) * 10 + (variable == 5);
}

int symbol() {
  int result = dlsym(RTLD_DEFAULT, "variable") == &variable;
  return result * 10 + (dlsym(RTLD_DEFAULT, "missing") == NULL);
}

#ifdef __aarch64__
int missing_variable() {
  return &missing == NULL;
}
#endif

static int calls;

static int one(void) {
  return 1;
}

static int two(void) {
  return 2;
}

static void *pick_two(void) {
  calls++;
  return two;
}

static void *pick_one(void) {
  return one;
}

int exported(void) __attribute__((ifunc("pick_two")));
__attribute__((visibility("hidden"))) int internal(void) __attribute__((ifunc("pick_one")));

int (*exported_pointer)(void) = exported;
static int (*internal_pointer)(void) = internal;

int functions() {
  int result = exported() == 2 && internal() == 1 && calls > 0;
  result = result * 10 + (exported_pointer() == 2 && internal_pointer() == 1);
  result = result * 10 + (exported_pointer == two && dlsym(RTLD_DEFAULT, "exported") == (void *) two);
  result = result * 10 + (needed_function() == 21 && ((int (*)(void)) dlsym(RTLD_DEFAULT, "needed_function"))() == 21);
  return result;
}

#ifdef MAIN
#define RUN(name) printf("%s %d\n", #name, name())
int main() {
  RUN(values);
  RUN(threads);
  RUN(of_another_library);
  RUN(library_of_thread);
  RUN(symbol);
#ifdef __aarch64__
  RUN(missing_variable);
#endif
  RUN(functions);
}
#endif
