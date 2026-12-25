#include "thread_locals.h"

// A thread local variable at a fixed place, which only a library that a program was linked with can have
__thread int fixed __attribute__((tls_model("initial-exec"))) = 5;

int get_fixed(void) {
  return fixed;
}

void set_fixed(int value) {
  fixed = value;
}
