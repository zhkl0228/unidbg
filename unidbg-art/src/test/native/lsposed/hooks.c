#include <dlfcn.h>
#include <jni.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

struct native_api {
  uint32_t version;
  int (*hook)(void *target, void *replacement, void **original);
  int (*unhook)(void *target);
};

static const struct native_api *api;
static char events[1024]; /* in their order */
static uint32_t *answer;  /* that of the app */
static uint32_t code[8];  /* what it had at first */

static void add_event(const char *event) {
  strlcat(events, events[0] == 0 ? "" : " ", sizeof(events));
  strlcat(events, event, sizeof(events));
}

static int (*original_answer)(void);
static int add_to_answer(void) {
  return original_answer() + 1000;
}
static int double_answer(void) {
  return original_answer() * 2;
}

static pid_t (*original_getppid)(void);
static pid_t replaced_getppid(void) {
  return -original_getppid();
}

static void opened(const char *name, void *handle) {
  if (name == NULL) {
    add_event("null");
    return;
  }
  const char *slash = strrchr(name, '/');
  add_event(slash == NULL ? name : slash + 1);
  if (strstr(name, "/libguest.so") != NULL) {
    answer = dlsym(handle, "answer");
    memcpy(code, answer, sizeof(code));
    add_event(api->hook(answer, add_to_answer, (void **) &original_answer) == 0 ? "hooked" : "failed");
  }
}

__attribute__((visibility("default")))
void (*native_init(const struct native_api *entries))(const char *, void *) {
  api = entries;
  add_event("init");
  return opened;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
  (void) vm, (void) reserved;
  add_event("JNI_OnLoad");
  return JNI_VERSION_1_6;
}

JNIEXPORT jstring JNICALL Java_com_example_lsposed_Hooks_run(JNIEnv *env, jclass type, jstring text) {
  (void) type;
  const char *command = (*env)->GetStringUTFChars(env, text, NULL);
  char result[1200] = "unknown";
  if (strcmp(command, "events") == 0) {
    snprintf(result, sizeof(result), "%u %s", api->version, events);
  } else if (strcmp(command, "open") == 0) { /* one that is there already, and the program */
    events[0] = 0;
    dlopen("libc.so", RTLD_NOW);
    dlopen("libmissing.so", RTLD_NOW);
    dlopen(NULL, RTLD_NOW);
    snprintf(result, sizeof(result), "%s", events);
  } else if (strcmp(command, "unhook") == 0) {
    int first = api->unhook(answer), second = api->unhook(answer);
    snprintf(result, sizeof(result), "%d %d %s", first, second, memcmp(code, answer, sizeof(code)) == 0 ? "as before" : "changed");
  } else if (strcmp(command, "hook") == 0) {
    void *original = original_answer;
    int first = api->hook(answer, double_answer, (void **) &original_answer), second = api->hook(answer, add_to_answer, NULL);
    snprintf(result, sizeof(result), "%d %d %s", first, second, original == original_answer ? "same" : "another");
  } else if (strcmp(command, "getppid") == 0) {
    pid_t before = getppid();
    int hooked = api->hook(getppid, replaced_getppid, (void **) &original_getppid);
    int during = getppid() == -before;
    int unhooked = api->unhook(getppid);
    snprintf(result, sizeof(result), "%d %d %d %d", hooked, during, unhooked, getppid() == before);
  }
  (*env)->ReleaseStringUTFChars(env, text, command);
  return (*env)->NewStringUTF(env, result);
}
