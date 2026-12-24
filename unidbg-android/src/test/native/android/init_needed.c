// No library defines it: the test registers it in libc.so
extern int record(int value);

__attribute__((constructor)) static void first(void) {
  record(1);
}

// Exported, so its entry in the init array is relocated by symbol
__attribute__((constructor)) void second(void) {
  record(2);
}

int needed_value(void) {
  return 10;
}
