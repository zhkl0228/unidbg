// The first of its initializers decides what the next one is, as that of a library that unpacks itself does. For DlopenTest.
static volatile int steps; // the digits are the functions that ran

static void run(int step) {
  steps = steps * 10 + step;
}

void replaced(void) {
  run(9);
}

void second(void) {
  run(2);
}

void third(void) {
  run(3);
}

typedef void (*initializer)(void);

void first(void);

__attribute__((used, section("__DATA,__mod_init_func,mod_init_funcs"))) static volatile initializer functions[] = {first, replaced, third};

void first(void) {
  run(1);
  functions[1] = second;
}

int get_steps(void) {
  return steps;
}
