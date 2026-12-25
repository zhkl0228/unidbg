// A program with thread local variables, which it finds at a place that is fixed when it is linked. ThreadLocalsTest calls
// its functions, whose numbers are what Linux gives: there main prints them.
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include "thread_locals.h"

__thread int own_variable = 3;
static __thread int own_zero;
static __thread char own_aligned[100] __attribute__((aligned(128)));

// 32-bit code finds those of a library through __tls_get_addr unless it is told that they have a fixed place
extern __thread int needed_zero __attribute__((tls_model("initial-exec")));

static int check(int own, int needed) {
  return own_variable == own && own_zero == 0 && (uintptr_t) own_aligned % 128 == 0 && own_aligned[99] == 0
      && needed_variable == needed && needed_variable_address() == &needed_variable && needed_zero == needed - 7
      && get_fixed() == needed - 2;
}

static void *start(void *arg) {
  int result = check(3, 7);
  own_variable = 30;
  needed_variable = 70;
  needed_zero = 63;
  set_fixed(68);
  return (void *) (intptr_t) (result * 10 + check(30, 70));
}

int program_values() {
  int result = check(3, 7);
  own_variable = 4;
  needed_variable = 8;
  needed_zero = 1;
  set_fixed(6);
  for (int i = 0; i < 2; i++) {
    pthread_t thread;
    void *of_thread;
    pthread_create(&thread, NULL, start, NULL);
    pthread_join(thread, &of_thread);
    result = result * 100 + (int) (intptr_t) of_thread;
  }
  result = result * 10 + check(4, 8);
  own_variable = 3;
  needed_variable = 7;
  needed_zero = 0;
  set_fixed(5);
  return result;
}

int main() {
  printf("program_values %d\n", program_values());
  return 0;
}
