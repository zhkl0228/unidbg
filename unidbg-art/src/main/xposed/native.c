/*
 * What the libraries of a module get from LSPosed: those in its list have a function native_init, which is called when they are opened.
 * It gets functions to hook native code, and can return one that is told of each library that is opened from then on.
 */
#include <android/log.h>
#include <dlfcn.h>
#include <jni.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "code.h"

typedef void (*opened_function)(const char *name, void *handle);

struct native_api {
  uint32_t version;
  int (*hook)(void *target, void *replacement, void **original);
  int (*unhook)(void *target);
};

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER; /* for the lists, which only become longer */

void *allocate_code(size_t size) {
  static pthread_mutex_t code_lock = PTHREAD_MUTEX_INITIALIZER;
  static char *code;
  static size_t left;
  pthread_mutex_lock(&code_lock);
  if (left < size) {
    left = (size_t) sysconf(_SC_PAGESIZE);
    code = mmap(NULL, left, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code == MAP_FAILED) {
      abort();
    }
  }
  void *result = code;
  code += size;
  left -= size;
  pthread_mutex_unlock(&code_lock);
  return result;
}

/* Where Dobby lets a function go, as it cannot let it go elsewhere later. */
struct gate {
  uint32_t code[2];
  void *replacement;
};

enum { PATCHED = 4 }; /* so many instructions Dobby changes at most */

struct native_hook {
  struct native_hook *next;
  uint32_t *target;
  bool active;
  struct gate *gate;
  void *original;                               /* runs the function as it was */
  uint32_t before[PATCHED], patched[PATCHED]; /* the first instructions of the function */
  size_t size;                                  /* of those that are changed */
};

static struct native_hook *native_hooks;
static int (*dobby_hook)(void *target, void *replacement, void **original);

static void write_code(void *target, const void *code, size_t size) {
  uintptr_t start = (uintptr_t) target & -(uintptr_t) sysconf(_SC_PAGESIZE);
  size_t length = (uintptr_t) target + size - start;
  if (mprotect((void *) start, length, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
    abort();
  }
  memcpy(target, code, size);
  mprotect((void *) start, length, PROT_READ | PROT_EXEC); /* what Dobby has left */
  __builtin___clear_cache(target, (char *) target + size);
}

static struct native_hook *find_hook(const void *target) {
  struct native_hook *hook = native_hooks;
  while (hook != NULL && hook->target != target) {
    hook = hook->next;
  }
  return hook;
}

static int create_hook(void *target, void *replacement, void **original) {
  struct native_hook *hook = calloc(1, sizeof(struct native_hook));
  hook->target = target;
  hook->gate = allocate_code(sizeof(struct gate));
  *hook->gate = (struct gate) {
    .code = {
      0x58000051, /* ldr x17, replacement */
      0xd61f0220, /* br x17 */
    },
    .replacement = replacement,
  };
  __builtin___clear_cache((char *) hook->gate, (char *) (hook->gate + 1));
  memcpy(hook->before, target, sizeof(hook->before));
  if (original == NULL) {
    original = &hook->original;
  }
  int result = dobby_hook(target, hook->gate, original); /* sets it before the function changes */
  if (result != 0) {
    free(hook);
    return result;
  }
  hook->original = *original;
  memcpy(hook->patched, target, sizeof(hook->patched));
  for (size_t i = 0; i < PATCHED; i++) {
    if (hook->before[i] != hook->patched[i]) {
      hook->size = (i + 1) * sizeof(uint32_t);
    }
  }
  hook->active = true;
  hook->next = native_hooks;
  native_hooks = hook;
  return 0;
}

/* As DobbyHook, which is what LSPosed has here: a function has one hook at a time. */
static int hook_native(void *target, void *replacement, void **original) {
  pthread_mutex_lock(&lock);
  struct native_hook *hook = find_hook(target);
  int result = -1;
  if (hook == NULL) {
    result = create_hook(target, replacement, original);
  } else if (!hook->active) {
    if (original != NULL) {
      *original = hook->original;
    }
    hook->gate->replacement = replacement;
    hook->active = true;
    write_code(target, hook->patched, hook->size);
    result = 0;
  }
  pthread_mutex_unlock(&lock);
  return result;
}

/* As DobbyDestroy: the function has its own code again. */
static int unhook_native(void *target) {
  pthread_mutex_lock(&lock);
  struct native_hook *hook = find_hook(target);
  int result = -1;
  if (hook != NULL && hook->active) {
    hook->active = false;
    write_code(target, hook->before, hook->size);
    result = 0;
  }
  pthread_mutex_unlock(&lock);
  return result;
}

struct library {
  struct library *next;
  char name[];
};

struct listener {
  struct listener *next;
  opened_function opened;
};

static struct library *libraries;
static struct listener *listeners, **last_listener = &listeners;

static bool ends_with(const char *text, const char *end) {
  size_t length = strlen(text), end_length = strlen(end);
  return length >= end_length && strcmp(text + length - end_length, end) == 0;
}

static bool is_of_module(const char *name) {
  const struct library *library = libraries;
  while (library != NULL && !ends_with(name, library->name)) {
    library = library->next;
  }
  return library != NULL;
}

/* The linker calls this for each library that it has opened. What it calls may open others. */
static void library_opened(const char *name, void *handle) {
  if (name != NULL && is_of_module(name)) {
    opened_function (*init)(const struct native_api *) = (opened_function (*)(const struct native_api *)) dlsym(handle, "native_init");
    static const struct native_api api = {.version = 2, .hook = hook_native, .unhook = unhook_native};
    opened_function opened = NULL;
    if (init == NULL) {
      __android_log_print(ANDROID_LOG_WARN, "Xposed", "%s has no native_init, but is in the list of a module", name);
    } else {
      opened = init(&api);
    }
    if (opened != NULL) {
      struct listener *listener = calloc(1, sizeof(struct listener));
      listener->opened = opened;
      pthread_mutex_lock(&lock);
      *last_listener = listener;
      last_listener = &listener->next;
      pthread_mutex_unlock(&lock);
    }
  }
  for (const struct listener *listener = listeners; listener != NULL; listener = listener->next) {
    listener->opened(name, handle);
  }
}

JNIEXPORT jlong JNICALL Java_com_github_unidbg_xposed_NativeLibraries_start(JNIEnv *env, jclass this, jlong hook) {
  (void) env;
  (void) this;
  dobby_hook = (int (*)(void *, void *, void **)) hook;
  return (jlong) library_opened;
}

JNIEXPORT void JNICALL Java_com_github_unidbg_xposed_NativeLibraries_add(JNIEnv *env, jclass this, jstring name) {
  (void) this;
  jsize length = (*env)->GetStringUTFLength(env, name);
  struct library *library = calloc(1, sizeof(struct library) + length + 1);
  (*env)->GetStringUTFRegion(env, name, 0, (*env)->GetStringLength(env, name), library->name);
  pthread_mutex_lock(&lock);
  library->next = libraries;
  libraries = library;
  pthread_mutex_unlock(&lock);
}
