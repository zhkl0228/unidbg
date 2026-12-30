#include <jni.h>
#include <stddef.h>

static jint answer;

/* Called as the library is in assets/native_init, before anything of Java calls it */
__attribute__((visibility("default")))
void *native_init(const void *api) {
  (void) api;
  answer = 43;
  return NULL;
}

JNIEXPORT jint JNICALL Java_com_example_module_Module_answer(JNIEnv *env, jclass type) {
  (void) env, (void) type;
  return answer;
}
