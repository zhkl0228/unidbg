extern int record(int value);
extern int needed_value(void); // libinit_needed.so

__attribute__((constructor)) static void first(void) {
  record(needed_value() + 1);
}

__attribute__((constructor)) static void second(void) {
  record(needed_value() + 2);
}
