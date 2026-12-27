#include <jni.h>
#include <pthread.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

// JNI in more than one thread, for JniThreadsTest. A function returns 0, or the line of what was wrong.

#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)
#define CHECK_THREAD(condition) do { if (!(condition)) return (void *) (long) __LINE__; } while (0)

static JavaVM *vm;
static jobject lock;

static int run(void *(*start)(void *), void *arg) {
    pthread_t thread;
    void *ret;
    return pthread_create(&thread, NULL, start, arg) == 0 && pthread_join(thread, &ret) == 0 ? (int) (long) ret : -1;
}

static jobject new_object(JNIEnv *env) {
    jclass cls = (*env)->FindClass(env, "java/lang/Object");
    return (*env)->NewObject(env, cls, (*env)->GetMethodID(env, cls, "<init>", "()V"));
}

static int thread_name_is(JNIEnv *env, const char *expected, const char *native) {
    jclass cls = (*env)->FindClass(env, "java/lang/Thread");
    jobject thread = (*env)->CallStaticObjectMethod(env, cls, (*env)->GetStaticMethodID(env, cls, "currentThread", "()Ljava/lang/Thread;"));
    jstring name = (*env)->CallObjectMethod(env, thread, (*env)->GetMethodID(env, cls, "getName", "()Ljava/lang/String;"));
    const char *chars = (*env)->GetStringUTFChars(env, name, NULL);
    int same = strcmp(chars, expected) == 0;
    (*env)->ReleaseStringUTFChars(env, name, chars);
    char comm[16] = "";
    prctl(PR_GET_NAME, comm);
    return same && (native == NULL || strcmp(comm, native) == 0);
}

static void *attach_thread(void *arg) {
    JNIEnv *env = (JNIEnv *) &env;
    CHECK_THREAD((*vm)->GetEnv(vm, (void **) &env, JNI_VERSION_1_6) == JNI_EDETACHED && env == NULL);
    CHECK_THREAD((*vm)->DetachCurrentThread(vm) == JNI_ERR);
    JavaVMAttachArgs args = {0x10008, "com.example.Worker", NULL};
    CHECK_THREAD((*vm)->AttachCurrentThread(vm, &env, &args) == JNI_EVERSION);
    args.version = JNI_VERSION_1_6;
    CHECK_THREAD((*vm)->AttachCurrentThread(vm, &env, &args) == JNI_OK && env != NULL);
    CHECK_THREAD(thread_name_is(env, "com.example.Worker", ".example.Worker"));
    JNIEnv *other = NULL;
    CHECK_THREAD((*vm)->GetEnv(vm, (void **) &other, JNI_VERSION_1_1) == JNI_OK && other != NULL);
    args.name = "ignored";
    CHECK_THREAD((*vm)->AttachCurrentThreadAsDaemon(vm, &other, &args) == JNI_OK);
    CHECK_THREAD(thread_name_is(env, "com.example.Worker", ".example.Worker"));
    CHECK_THREAD((*vm)->DetachCurrentThread(vm) == JNI_OK);
    CHECK_THREAD((*vm)->GetEnv(vm, (void **) &env, JNI_VERSION_1_6) == JNI_EDETACHED);
    CHECK_THREAD((*vm)->AttachCurrentThread(vm, &env, NULL) == JNI_OK);
    CHECK_THREAD(thread_name_is(env, "Thread-1", "Thread-1"));
    (*vm)->DetachCurrentThread(vm);
    return NULL;
}

static int attach(JNIEnv *env) {
    JNIEnv *other = NULL;
    CHECK((*env)->GetVersion(env) == JNI_VERSION_1_6);
    CHECK((*vm)->GetEnv(vm, (void **) &other, JNI_VERSION_1_4) == JNI_OK && other == env);
    CHECK((*vm)->GetEnv(vm, (void **) &other, 0x10008) == JNI_EVERSION);
    CHECK((*vm)->AttachCurrentThread(vm, &other, NULL) == JNI_OK && thread_name_is(env, "main", NULL));
    return run(attach_thread, NULL);
}

static volatile int inside, errors, total;

static void *monitor_thread(void *arg) {
    JNIEnv *env;
    (*vm)->AttachCurrentThread(vm, &env, NULL);
    for (int i = 0; i < 20; i++) {
        if ((*env)->MonitorEnter(env, lock) != JNI_OK || (*env)->MonitorEnter(env, lock) != JNI_OK) errors++;
        if (inside++ != 0) errors++;
        usleep(100); // the others run meanwhile
        if ((*env)->MonitorExit(env, lock) != JNI_OK) errors++; // it has entered twice
        usleep(100);
        if (--inside != 0) errors++;
        total++;
        if ((*env)->MonitorExit(env, lock) != JNI_OK) errors++;
    }
    (*vm)->DetachCurrentThread(vm);
    return NULL;
}

static void *exit_thread(void *arg) {
    JNIEnv *env;
    (*vm)->AttachCurrentThread(vm, &env, NULL);
    CHECK_THREAD((*env)->MonitorExit(env, lock) == JNI_ERR); // the main thread has entered it
    jthrowable throwable = (*env)->ExceptionOccurred(env);
    CHECK_THREAD(throwable != NULL);
    (*env)->ExceptionClear(env);
    CHECK_THREAD((*env)->IsInstanceOf(env, throwable, (*env)->FindClass(env, "java/lang/IllegalMonitorStateException")));
    CHECK_THREAD((*env)->IsInstanceOf(env, throwable, (*env)->FindClass(env, "java/lang/RuntimeException")));
    (*vm)->DetachCurrentThread(vm);
    return NULL;
}

static void *keep_thread(void *arg) {
    JNIEnv *env;
    (*vm)->AttachCurrentThread(vm, &env, NULL);
    CHECK_THREAD((*env)->MonitorEnter(env, lock) == JNI_OK);
    (*vm)->DetachCurrentThread(vm); // exits it
    return NULL;
}

static int monitors(JNIEnv *env) {
    lock = (*env)->NewGlobalRef(env, new_object(env));
    pthread_t threads[3];
    for (int i = 0; i < 3; i++) CHECK(pthread_create(&threads[i], NULL, monitor_thread, NULL) == 0);
    for (int i = 0; i < 3; i++) CHECK(pthread_join(threads[i], NULL) == 0);
    CHECK(errors == 0 && total == 60);

    CHECK((*env)->MonitorExit(env, lock) == JNI_ERR && (*env)->ExceptionCheck(env)); // of none
    (*env)->ExceptionClear(env);
    CHECK((*env)->MonitorEnter(env, lock) == JNI_OK);
    int line = run(exit_thread, NULL);
    CHECK((*env)->MonitorExit(env, lock) == JNI_OK);
    if (line != 0) return line;
    line = run(keep_thread, NULL);
    if (line != 0) return line;
    CHECK((*env)->MonitorEnter(env, lock) == JNI_OK && (*env)->MonitorExit(env, lock) == JNI_OK);
    return 0;
}

static int same_objects(JNIEnv *env) {
    jclass cls = (*env)->FindClass(env, "java/util/ArrayList");
    jobject list = (*env)->NewObject(env, cls, (*env)->GetMethodID(env, cls, "<init>", "()V"));
    jmethodID add = (*env)->GetMethodID(env, cls, "add", "(Ljava/lang/Object;)Z"), get = (*env)->GetMethodID(env, cls, "get", "(I)Ljava/lang/Object;");
    jclass builder = (*env)->FindClass(env, "java/lang/StringBuilder");
    jbyteArray bytes = (*env)->NewByteArray(env, 3);
    jobject objects[] = {(*env)->NewObject(env, builder, (*env)->GetMethodID(env, builder, "<init>", "()V")), (*env)->NewStringUTF(env, "text"), bytes, new_object(env)};
    for (int i = 0; i < 4; i++) {
        CHECK((*env)->CallBooleanMethod(env, list, add, objects[i]));
    }
    for (int i = 0; i < 4; i++) {
        jobject first = (*env)->CallObjectMethod(env, list, get, i), second = (*env)->CallObjectMethod(env, list, get, i);
        CHECK((*env)->IsSameObject(env, first, second) && (*env)->IsSameObject(env, first, objects[i]));
        CHECK(!(*env)->IsSameObject(env, first, objects[(i + 1) % 4]) && !(*env)->IsSameObject(env, first, NULL));
        CHECK((*env)->MonitorEnter(env, first) == JNI_OK && (*env)->MonitorExit(env, second) == JNI_OK);
    }
    CHECK(!(*env)->IsSameObject(env, (*env)->NewStringUTF(env, "text"), objects[1])); // an equal one
    CHECK((*env)->IsSameObject(env, NULL, NULL));
    return 0;
}

static jint run_test(JNIEnv *env, jclass cls, jint function) {
    int (*functions[])(JNIEnv *) = {attach, monitors, same_objects};
    return functions[function](env);
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *java_vm, void *reserved) {
    vm = java_vm;
    JNIEnv *env;
    if ((*vm)->GetEnv(vm, (void **) &env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
    JNINativeMethod method = {"run", "(I)I", (void *) run_test};
    return (*env)->RegisterNatives(env, (*env)->FindClass(env, "com/github/unidbg/JniThreads"), &method, 1) == JNI_OK ? JNI_VERSION_1_6 : JNI_ERR;
}
