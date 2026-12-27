// Has several versions of a function, and one without a version, for symbol_versions of installed_app.c and for version_user.c,
// which is linked to the library that this makes with -DNEWER.
int answer_1() {
  return 1;
}

int answer_2() {
  return 2;
}

__asm__(".symver answer_1, answer@V_1");
#ifdef NEWER
int answer_3() {
  return 3;
}

__asm__(".symver answer_2, answer@V_2");
__asm__(".symver answer_3, answer@@V_3"); // the default
#else
__asm__(".symver answer_2, answer@@V_2"); // the default
#endif

int without_version() {
  return 3;
}

// Has no default version.
int obsolete_1() {
  return 4;
}

__asm__(".symver obsolete_1, obsolete@V_1");
