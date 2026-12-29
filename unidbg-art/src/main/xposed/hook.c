/*
 * Lets the calls of a method come to HookedMethod.call: the runtime calls a function of JNI for the method then, one of its own for
 * each, which createFunction makes.
 */
#include <jni.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

struct hook {
  jobject method; /* the HookedMethod */
  bool is_static;
  char types[];
};

struct function {
  uint32_t code[4];
  const struct hook *hook;
  void (*entry)(void);
};

/*
 * x17 has the hook. The registers with arguments go to the stack in the order of the numbers that call_hook has for them, below the
 * arguments that are there already.
 */
void entry(void);
__asm__(
  "  .text\n"
  "  .hidden entry\n"
  "  .type entry, %function\n"
  "entry:\n"
  "  .cfi_startproc\n"
  "  stp x29, x30, [sp, #-144]!\n"
  "  .cfi_def_cfa_offset 144\n"
  "  .cfi_offset x29, -144\n"
  "  .cfi_offset x30, -136\n"
  "  mov x29, sp\n"
  "  stp x0, x1, [sp, #16]\n"
  "  stp x2, x3, [sp, #32]\n"
  "  stp x4, x5, [sp, #48]\n"
  "  stp x6, x7, [sp, #64]\n"
  "  stp d0, d1, [sp, #80]\n"
  "  stp d2, d3, [sp, #96]\n"
  "  stp d4, d5, [sp, #112]\n"
  "  stp d6, d7, [sp, #128]\n"
  "  mov x0, x17\n"
  "  add x1, sp, #16\n"
  "  add x2, sp, #144\n"
  "  bl call_hook\n"
  "  fmov d0, x0\n" /* where the result is if it is a floating-point number */
  "  ldp x29, x30, [sp], #144\n"
  "  ret\n"
  "  .cfi_endproc\n"
  "  .size entry, . - entry\n"
);

static jmethodID call;

__attribute__((visibility("hidden"), used))
uint64_t call_hook(const struct hook *hook, const uint64_t *registers, const uint64_t *stack) {
  JNIEnv *env = (JNIEnv *) registers[0];
  const char *types = hook->types + 1;
  jsize count = (jsize) strlen(types);
  jobjectArray args = (*env)->NewObjectArray(env, count, (*env)->FindClass(env, "java/lang/Object"), NULL);
  jlong values[count + 1];
  memset(values, 0, sizeof(values));
  int general = 2, vector = 8;
  for (jsize i = 0; i < count; i++) {
    bool floating_point = types[i] == 'F' || types[i] == 'D';
    uint64_t value = floating_point ? (vector < 16 ? registers[vector++] : *stack++) : (general < 8 ? registers[general++] : *stack++);
    if (types[i] == 'L') {
      (*env)->SetObjectArrayElement(env, args, i, (jobject) value);
    } else {
      values[i] = (jlong) value;
    }
  }
  jlongArray bits = (*env)->NewLongArray(env, count + 1);
  (*env)->SetLongArrayRegion(env, bits, 0, count + 1, values);

  jobject target = hook->is_static ? NULL : (jobject) registers[1];
  jobject result = (*env)->CallObjectMethod(env, hook->method, call, target, args, bits);
  if ((*env)->ExceptionCheck(env)) {
    return 0;
  }
  if (hook->types[0] == 'L') {
    return (uint64_t) result;
  }
  (*env)->GetLongArrayRegion(env, bits, count, 1, values);
  return (uint64_t) values[0];
}

/* One thread at a time makes a HookedMethod */
JNIEXPORT jlong JNICALL Java_com_github_unidbg_xposed_HookedMethod_createFunction(JNIEnv *env, jobject this, jstring types, jboolean is_static) {
  static struct function *functions;
  static size_t left;
  if (left == 0) {
    size_t size = (size_t) sysconf(_SC_PAGESIZE);
    functions = mmap(NULL, size, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (functions == MAP_FAILED) {
      abort();
    }
    left = size / sizeof(struct function);
    call = (*env)->GetMethodID(env, (*env)->GetObjectClass(env, this), "call", "(Ljava/lang/Object;[Ljava/lang/Object;[J)Ljava/lang/Object;");
  }

  jsize length = (*env)->GetStringUTFLength(env, types);
  struct hook *hook = malloc(sizeof(struct hook) + length + 1);
  hook->method = (*env)->NewGlobalRef(env, this);
  hook->is_static = is_static;
  (*env)->GetStringUTFRegion(env, types, 0, (*env)->GetStringLength(env, types), hook->types);
  hook->types[length] = 0;

  struct function *function = functions++;
  left--;
  *function = (struct function) {
    .code = {
      0x58000091, /* ldr x17, hook */
      0x580000b0, /* ldr x16, entry */
      0xd61f0200, /* br x16 */
      0xd503201f, /* nop */
    },
    .hook = hook,
    .entry = entry,
  };
  __builtin___clear_cache((char *) function, (char *) (function + 1));
  return (jlong) function;
}

JNIEXPORT jobject JNICALL Java_com_github_unidbg_xposed_ConstructorInvoker_allocate(JNIEnv *env, jclass this, jclass type) {
  (void) this;
  return (*env)->AllocObject(env, type);
}
