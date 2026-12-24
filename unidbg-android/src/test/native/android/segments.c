// Values in every kind of section, for a library whose segments share a page

#define HIDDEN __attribute__((visibility("hidden"))) // no relocations

HIDDEN extern const volatile int constants[250];
HIDDEN extern int data[250];
HIDDEN extern int zeros[500];

const volatile int constants[250] = {[0] = 1, [249] = 2};
int data[250] = {[0] = 3, [249] = 4};
int zeros[500];

// 12340 when all is where it belongs
__attribute__((visibility("default"))) int check_segments(void) {
  int wrong = 0;
  for (int i = 0; i < 500; i++) {
    wrong |= zeros[i];
  }
  zeros[499] = 5;
  data[1] = 6;
  return constants[0] * 10000 + constants[249] * 1000 + data[0] * 100 + data[249] * 10 + (wrong != 0 || zeros[499] != 5 || data[1] != 6);
}
