#include <dlfcn.h>
#include <jni.h>
#include <stdio.h>

int answer(void);

JNIEXPORT jstring JNICALL Java_com_example_Guest_describe(JNIEnv *env, jclass clazz, jstring text, jintArray numbers) {
    jsize count = (*env)->GetArrayLength(env, numbers);
    jint *elements = (*env)->GetIntArrayElements(env, numbers, NULL);
    jint sum = 0;
    for (jsize i = 0; i < count; i++) {
        sum += elements[i];
        elements[i] = 0;
    }
    (*env)->ReleaseIntArrayElements(env, numbers, elements, 0);
    jmethodID method = (*env)->GetStaticMethodID(env, clazz, "back", "(I)Ljava/lang/String;");
    jstring back = (*env)->CallStaticObjectMethod(env, clazz, method, (*env)->GetStringLength(env, text));
    const char *chars = (*env)->GetStringUTFChars(env, back, NULL);
    char result[128];
    snprintf(result, sizeof(result), "%s, sum %d", chars, sum);
    (*env)->ReleaseStringUTFChars(env, back, chars);
    return (*env)->NewStringUTF(env, result);
}

JNIEXPORT jint JNICALL Java_com_example_Guest_answer(JNIEnv *env, jclass clazz) {
    return answer();
}

JNIEXPORT jint JNICALL Java_com_example_Guest_accessible(JNIEnv *env, jclass clazz, jstring directory) {
    char path[256];
    const char *chars = (*env)->GetStringUTFChars(env, directory, NULL);
    snprintf(path, sizeof(path), "%s/libcrypto.so", chars);
    (*env)->ReleaseStringUTFChars(env, directory, chars);
    const char *names[] = {"libandroid.so", path, "libart.so", "/apex/com.android.art/lib64/libart.so"};
    jint bits = 0;
    for (int i = 0; i < 4; i++) {
        bits |= (dlopen(names[i], RTLD_NOW) != NULL) << i;
    }
    return bits;
}

JNIEXPORT jint JNICALL Java_com_example_Guest_defaults(JNIEnv *env, jclass clazz) {
    return (dlsym(RTLD_DEFAULT, "malloc") != NULL) | (dlsym(RTLD_DEFAULT, "answer") == (void *) answer) << 1 | (dlsym(RTLD_DEFAULT, "JNI_CreateJavaVM") != NULL) << 2;
}
