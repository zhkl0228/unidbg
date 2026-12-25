#include "thread_locals.h"

__thread int needed_variable = 7;
__thread int needed_zero;

int *needed_variable_address(void) {
  return &needed_variable;
}

static int picked(void) {
  return 21;
}

static void *pick(void) {
  return picked;
}

int needed_function(void) __attribute__((ifunc("pick")));
