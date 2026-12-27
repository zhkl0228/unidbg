// Has two versions of a function, and one without a version, for symbol_versions of installed_app.c.
int answer_1() {
  return 1;
}

int answer_2() {
  return 2;
}

__asm__(".symver answer_1, answer@V_1");
__asm__(".symver answer_2, answer@@V_2"); // the default

int without_version() {
  return 3;
}
