// The first of its init functions decides what the next ones are, as that of a library that unpacks itself does.
#include <stdint.h>

static volatile int steps; // the digits are the functions that ran

static void run(int step) {
  steps = steps * 10 + step;
}

void replaced() {
  run(9);
}

void skipped() {
  run(8);
}

void second() {
  run(2);
}

void third() {
  run(3);
}

typedef void (*init_function)();

void first();

__attribute__((used, section(".init_array"))) static volatile init_function functions[] = {first, replaced, skipped, third};

void first() {
  run(1);
  functions[1] = second;
  functions[2] = (init_function) (intptr_t) -1;
}

int get_steps() {
  return steps;
}
