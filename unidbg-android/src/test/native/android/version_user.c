// Calls the versions of a function that symbol_versions.c has, and one that it has not, for RelocationsTest.
int answer_1();
int answer_2();
int answer_3();
int obsolete_1();
int without_version();

__asm__(".symver answer_1, answer@V_1");
__asm__(".symver answer_2, answer@V_2");
__asm__(".symver answer_3, answer@V_3");
__asm__(".symver obsolete_1, obsolete@V_1");

int call_versions() {
  return answer_1() * 1000 + answer_2() * 100 + obsolete_1() * 10 + without_version();
}

int call_missing_version() {
  return answer_3();
}
