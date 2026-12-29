#include <jni.h>

JNIEXPORT jint JNICALL Java_com_example_module_Module_answer(JNIEnv *env, jclass type) {
  (void) env, (void) type;
  return 43;
}
