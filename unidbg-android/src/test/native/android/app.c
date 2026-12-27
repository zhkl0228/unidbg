// A library with JNI_OnLoad and a program for AndroidAppTest, which gives what is checked here: each digit of a number tells
// whether something was right.
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <jni.h>
#include <link.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/syscall.h>
#include <sys/system_properties.h>
#include <unistd.h>

static volatile int initialized; // else the compiler does the work of the constructor
static int loaded;

__attribute__((constructor)) static void initialize() {
  initialized = 1;
}

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
  JNIEnv *env;
  if ((*vm)->GetEnv(vm, (void **) &env, JNI_VERSION_1_6) != JNI_OK) {
    return JNI_ERR;
  }
  jclass app = (*env)->FindClass(env, "com/github/unidbg/App");
  jmethodID next = (*env)->GetStaticMethodID(env, app, "next", "(I)I");
  loaded = initialized && (*env)->CallStaticIntMethod(env, app, next, 41) == 42;
  return JNI_VERSION_1_6;
}

/**
 * @param length that of expected with a NUL
 */
static int contains(const char *path, const char *expected, size_t length) {
  char content[256];
  int fd = open(path, O_RDONLY);
  ssize_t size = read(fd, content, sizeof(content));
  close(fd);
  return size == (ssize_t) length && memcmp(content, expected, length) == 0;
}

static void *start(void *arg) {
  *(int *) arg = 1;
  return arg;
}

int environment(const char *process) {
  char value[PROP_VALUE_MAX];
  int result = loaded;
  result = result * 10 + (__system_property_get("test.app", value) == 4 && strcmp(value, "here") == 0);
  result = result * 10 + contains("/proc/self/cmdline", process, strlen(process) + 1);
  result = result * 10 + contains("/data/local/tmp/app.txt", "from Java", 10);
  int started = 0;
  pthread_t thread;
  pthread_create(&thread, NULL, start, &started);
  pthread_join(thread, NULL);
  result = result * 10 + started;
  return result * 10 + (syscall(1000) == 4711); // which the handler of the test has
}

// What AbstractApp.call passes and gets
int64_t mixed(int a, int64_t b, bool c, const char *string, uint8_t *bytes, int length, const void *null) {
  int64_t sum = a + b + c + (int64_t) strlen(string) + (null == NULL);
  for (int i = 0; i < length; i++) {
    sum += bytes[i]++;
  }
  return sum;
}

double scale(double a, float b, int c) {
  return a * b + c;
}

float half(float value) {
  return value / 2;
}

const char *greeting(const char *name) {
  static char text[64];
  snprintf(text, sizeof(text), "Hello, %s", name);
  return name ? text : NULL;
}

void crash(void) {
  *(volatile int *) 8 = 1;
}

static void *end(void *arg) {
  exit(*(int *) arg);
}

/** Has another thread end the process, for which this one waits. */
int end_in_thread(int status) {
  pthread_t thread;
  pthread_create(&thread, NULL, end, &status);
  pthread_join(thread, NULL);
  return -2;
}

// The native methods of com.github.unidbg.App, which JniCall calls
#define NATIVE(type, name, ...) JNIEXPORT type JNICALL Java_com_github_unidbg_App_##name(JNIEnv *env, jobject self, ##__VA_ARGS__)

NATIVE(jstring, describe, jboolean z, jbyte b, jchar c, jshort s, jint i, jlong j, jfloat f, jdouble d, jstring string, jbyteArray bytes, jintArray ints) {
  const char *chars = (*env)->GetStringUTFChars(env, string, NULL);
  jbyte *b_elements = (*env)->GetByteArrayElements(env, bytes, NULL);
  jint *i_elements = (*env)->GetIntArrayElements(env, ints, NULL);
  char text[128];
  snprintf(text, sizeof(text), "%d %d %c %d %d %lld %.2f %.3f %s %d %d", z, b, c, s, i, (long long) j, f, d, chars, b_elements[1], i_elements[1]);
  b_elements[0] = 100;
  i_elements[0] = 100000;
  (*env)->ReleaseIntArrayElements(env, ints, i_elements, 0);
  (*env)->ReleaseByteArrayElements(env, bytes, b_elements, 0);
  (*env)->ReleaseStringUTFChars(env, string, chars);
  return (*env)->NewStringUTF(env, text);
}

NATIVE(jboolean, not, jboolean value) { return !value; }
NATIVE(jbyte, nextByte, jbyte value) { return value + 1; }
NATIVE(jchar, nextChar, jchar value) { return value + 1; }
NATIVE(jshort, nextShort, jshort value) { return value + 1; }
NATIVE(jint, nextInt, jint value) { return value + 1; }
NATIVE(jlong, nextLong, jint before, jlong value) { return value + 1; }
NATIVE(jfloat, nextFloat, jfloat value) { return value + 1; }
NATIVE(jdouble, nextDouble, jint before, jdouble value) { return value + 1; }
NATIVE(jobject, itself) { return self; }
NATIVE(jobject, same, jobject value) { return value; }

NATIVE(jbyteArray, copy, jbyteArray bytes) {
  jsize length = (*env)->GetArrayLength(env, bytes);
  jbyteArray copy = (*env)->NewByteArray(env, length);
  jbyte *elements = (*env)->GetByteArrayElements(env, bytes, NULL);
  (*env)->SetByteArrayRegion(env, copy, 0, length, elements);
  (*env)->ReleaseByteArrayElements(env, bytes, elements, JNI_ABORT);
  return copy;
}

NATIVE(void, refuse, jstring message) {
  const char *chars = (*env)->GetStringUTFChars(env, message, NULL);
  (*env)->ThrowNew(env, (*env)->FindClass(env, "java/lang/SecurityException"), chars);
  (*env)->ReleaseStringUTFChars(env, message, chars);
}

NATIVE(void, callMissing) {
  jclass app = (*env)->FindClass(env, "com/github/unidbg/App");
  (*env)->CallStaticVoidMethod(env, app, (*env)->GetStaticMethodID(env, app, "missing", "()V"));
}

// Where the program is by the auxiliary vector, and its path.
static int tells_of_program(char *argv[]) {
  const ElfW(Phdr) *headers = (const ElfW(Phdr) *) getauxval(AT_PHDR);
  const ElfW(Ehdr) *header = (const ElfW(Ehdr) *) headers - 1; // they are behind it
  int is_program = 0;
  for (unsigned long i = 0; i < getauxval(AT_PHNUM); i++) {
    if (headers[i].p_type == PT_PHDR) {
      uintptr_t moved_by = (uintptr_t) headers - headers[i].p_vaddr; // 0 for app_fixed_program
      is_program = memcmp(header, ELFMAG, SELFMAG) == 0 && getauxval(AT_ENTRY) == moved_by + header->e_entry;
    }
  }
  int result = is_program && getauxval(AT_PHENT) == sizeof(ElfW(Phdr));
  const char *path = (const char *) getauxval(AT_EXECFN);
  char executable[256] = {0};
  result += 10 * (readlink("/proc/self/exe", executable, sizeof(executable) - 1) > 0 && strcmp(path, executable) == 0);
  result += 100 * (strcmp(strrchr(path, '/') + 1, argv[0]) == 0);
  return result;
}

#ifndef PROGRAM
#define PROGRAM "app_program"
#endif

#ifdef __LP64__ // 32-bit code has the function since Android 5
struct found {
  const void *headers;
  uintptr_t moved_by;
  int count;
};

static int look(struct dl_phdr_info *info, size_t size, void *data) {
  struct found *found = data;
  if (info->dlpi_phdr == found->headers) {
    found->moved_by = info->dlpi_addr;
    found->count++;
  }
  return 0;
}
#endif

/**
 * It starts with the header of the file, which app_fixed_program asks for at an address of its own.
 */
static int tells_of_base() {
  const ElfW(Phdr) *headers = (const ElfW(Phdr) *) getauxval(AT_PHDR), *first = headers;
  while (first->p_type != PT_LOAD) {
    first++;
  }
  Dl_info info;
  int result = dladdr(tells_of_base, &info) != 0 && info.dli_fbase == (const ElfW(Ehdr) *) headers - 1;
#ifdef __LP64__
  struct found found = {headers, 0, 0};
  dl_iterate_phdr(look, &found);
  return result * 10 + (found.count == 1 && found.moved_by == (uintptr_t) info.dli_fbase - first->p_vaddr);
#else
  return result * 10 + 1;
#endif
}

int main(int argc, char *argv[]) {
  if (argc == 2) {
    switch (argv[1][0]) {
      case 'e':
        exit(5);
      case 't':
        return end_in_thread(6);
      case 'c':
        crash();
      case 'a':
        return tells_of_program(argv);
      case 'b':
        return tells_of_base();
      case 'i':
        return initialized;
    }
  }
  static const char arguments[] = PROGRAM "\0-v\0a.txt";
  int result = argc == 3 && strcmp(argv[0], PROGRAM) == 0 && strcmp(argv[1], "-v") == 0 && strcmp(argv[2], "a.txt") == 0;
  return result * 10 + contains("/proc/self/cmdline", arguments, sizeof(arguments));
}
