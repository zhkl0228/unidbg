// A library whose only relocation is the one of the PLT, so its dynamic section does not tell the size of an entry.
extern int abs(int value);

int call_abs(int value) {
  return abs(value) + 1;
}
