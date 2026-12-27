// A library with a function that the program (-DPROGRAM) has as well, for RelocationsTest: all of its relocations get that of
// the program.
int common();
int call();
int call_pointer();
int call_address();

#ifdef PROGRAM
int common() {
  return 2;
}

int call_all() {
  return call() * 100 + call_pointer() * 10 + call_address();
}

int main() {
  return call_all();
}
#else
static volatile int one = 1;

__attribute__((noinline)) int common() {
  return one;
}

int (*volatile pointer)() = common;

int call() {
  return common();
}

int call_pointer() {
  return pointer();
}

int call_address() {
  int (*volatile address)() = common;
  return address();
}
#endif
