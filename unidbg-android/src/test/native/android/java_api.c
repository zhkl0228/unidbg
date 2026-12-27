#include <jni.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/time.h>
#include <time.h>

// Uses classes of Java and Android for JavaApiTest, which has no class of its own for them. A function returns 0, or the line
// of what was wrong.

#define CHECK(condition) do { if (!(condition) || (*env)->ExceptionCheck(env)) return __LINE__; } while (0)

enum { VARIADIC, VA_LIST, ARRAY }; // the ways to pass arguments, which arrive at different methods of a Jni

static int way;

static void fill(jvalue *values, const char *signature, va_list args) {
    for (const char *c = signature + 1; *c != ')'; c++, values++) {
        switch (*c) {
            case 'Z': values->z = va_arg(args, jint); break;
            case 'C': values->c = va_arg(args, jint); break;
            case 'I': values->i = va_arg(args, jint); break;
            case 'J': values->j = va_arg(args, jlong); break;
            case 'D': values->d = va_arg(args, jdouble); break;
            default: values->l = va_arg(args, jobject);
        }
        while (*c == '[') c++;
        if (*c == 'L') c = strchr(c, ';');
    }
}

#define CALL(Type, type) \
static type call##Type(JNIEnv *env, jobject object, const char *cls, const char *name, const char *signature, ...) { \
    jclass clazz = (*env)->FindClass(env, cls); \
    jmethodID id = object == NULL ? (*env)->GetStaticMethodID(env, clazz, name, signature) : (*env)->GetMethodID(env, clazz, name, signature); \
    jvalue values[8]; \
    va_list args; \
    va_start(args, signature); \
    if (way != VA_LIST) fill(values, signature, args); \
    type ret = way == VA_LIST ? (object == NULL ? (*env)->CallStatic##Type##MethodV(env, clazz, id, args) : (*env)->Call##Type##MethodV(env, object, id, args)) : \
        (object == NULL ? (*env)->CallStatic##Type##MethodA(env, clazz, id, values) : (*env)->Call##Type##MethodA(env, object, id, values)); \
    va_end(args); \
    return ret; \
}
CALL(Object, jobject)
CALL(Int, jint)
CALL(Long, jlong)
CALL(Boolean, jboolean)

static jmethodID method(JNIEnv *env, const char *cls, const char *name, const char *signature) {
    return (*env)->GetMethodID(env, (*env)->FindClass(env, cls), name, signature);
}

static jmethodID static_method(JNIEnv *env, const char *cls, const char *name, const char *signature) {
    return (*env)->GetStaticMethodID(env, (*env)->FindClass(env, cls), name, signature);
}

// The functions with an ellipsis need the arguments where they are called.
#define object_call(object, cls, name, signature, ...) (way != VARIADIC ? callObject(env, object, cls, name, signature, ##__VA_ARGS__) : \
    (object) == NULL ? (*env)->CallStaticObjectMethod(env, (*env)->FindClass(env, cls), static_method(env, cls, name, signature), ##__VA_ARGS__) : \
    (*env)->CallObjectMethod(env, object, method(env, cls, name, signature), ##__VA_ARGS__))

static jobject new_object(JNIEnv *env, const char *cls, const char *signature, ...) {
    jclass clazz = (*env)->FindClass(env, cls);
    jmethodID id = (*env)->GetMethodID(env, clazz, "<init>", signature);
    jvalue values[8];
    va_list args;
    va_start(args, signature);
    if (way != VA_LIST) fill(values, signature, args);
    jobject ret = way == VA_LIST ? (*env)->NewObjectV(env, clazz, id, args) : (*env)->NewObjectA(env, clazz, id, values);
    va_end(args);
    return ret;
}

static int equals(JNIEnv *env, jstring string, const char *expected) {
    if (string == NULL) return 0;
    const char *chars = (*env)->GetStringUTFChars(env, string, NULL);
    int ret = strcmp(chars, expected) == 0;
    if (!ret) printf("%s, expected %s\n", chars, expected);
    (*env)->ReleaseStringUTFChars(env, string, chars);
    return ret;
}

static jstring build_field(JNIEnv *env, const char *cls, const char *name) {
    jclass clazz = (*env)->FindClass(env, cls);
    return (*env)->GetStaticObjectField(env, clazz, (*env)->GetStaticFieldID(env, clazz, name, "Ljava/lang/String;"));
}

static jstring string_field(JNIEnv *env, jobject object, const char *name) {
    jclass clazz = (*env)->GetObjectClass(env, object);
    return (*env)->GetObjectField(env, object, (*env)->GetFieldID(env, clazz, name, "Ljava/lang/String;"));
}

// Signs the parameters of a request.
static jint sign(JNIEnv *env) {
    jclass type = (*env)->FindClass(env, "java/util/TreeMap");
    jobject map = (*env)->AllocObject(env, type);
    (*env)->CallNonvirtualVoidMethod(env, map, type, (*env)->GetMethodID(env, type, "<init>", "()V"));
    const char *names[] = {"time", "id", "name"};
    for (int i = 0; i < 3; i++) {
        jstring value = object_call(NULL, "java/lang/String", "valueOf", "(I)Ljava/lang/String;", 100 + i);
        jobject former = object_call(map, "java/util/Map", "put", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", (*env)->NewStringUTF(env, names[i]), value);
        CHECK(former == NULL);
    }
    CHECK(callInt(env, map, "java/util/Map", "size", "()I") == 3);

    jobject text = new_object(env, "java/lang/StringBuilder", "()V");
    jobject entries = object_call(map, "java/util/Map", "entrySet", "()Ljava/util/Set;");
    jobject iterator = object_call(entries, "java/util/Set", "iterator", "()Ljava/util/Iterator;");
    while (callBoolean(env, iterator, "java/util/Iterator", "hasNext", "()Z")) {
        jobject entry = object_call(iterator, "java/util/Iterator", "next", "()Ljava/lang/Object;");
        CHECK((*env)->IsInstanceOf(env, entry, (*env)->FindClass(env, "java/util/Map$Entry")));
        jobject key = object_call(entry, "java/util/Map$Entry", "getKey", "()Ljava/lang/Object;");
        jobject value = object_call(entry, "java/util/Map$Entry", "getValue", "()Ljava/lang/Object;");
        const char *append = "(Ljava/lang/String;)Ljava/lang/StringBuilder;";
        jobject same = object_call(text, "java/lang/StringBuilder", "append", append, key);
        CHECK((*env)->IsSameObject(env, same, text));
        object_call(text, "java/lang/StringBuilder", "append", "(C)Ljava/lang/StringBuilder;", '=');
        object_call(text, "java/lang/StringBuilder", "append", append, value);
    }
    jstring joined = object_call(text, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;");
    CHECK(equals(env, joined, "id=101name=102time=100"));

    jobject digest = object_call(NULL, "java/security/MessageDigest", "getInstance", "(Ljava/lang/String;)Ljava/security/MessageDigest;", (*env)->NewStringUTF(env, "MD5"));
    jbyteArray data = object_call(joined, "java/lang/String", "getBytes", "(Ljava/lang/String;)[B", (*env)->NewStringUTF(env, "UTF-8"));
    CHECK((*env)->GetArrayLength(env, data) == 22);
    jbyteArray md5 = object_call(digest, "java/security/MessageDigest", "digest", "([B)[B", data);
    CHECK((*env)->GetArrayLength(env, md5) == 16);
    jobject number = new_object(env, "java/math/BigInteger", "(I[B)V", 1, md5);
    jobjectArray args = (*env)->NewObjectArray(env, 1, (*env)->FindClass(env, "java/lang/Object"), number);
    jstring hex = object_call(NULL, "java/lang/String", "format", "(Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/String;", (*env)->NewStringUTF(env, "%032x"), args);
    CHECK(equals(env, hex, "e79a700a746c935233a8427b3f8e759e"));

    jobject key = new_object(env, "javax/crypto/spec/SecretKeySpec", "([BLjava/lang/String;)V", md5, (*env)->NewStringUTF(env, "AES"));
    jobject cipher = object_call(NULL, "javax/crypto/Cipher", "getInstance", "(Ljava/lang/String;)Ljavax/crypto/Cipher;", (*env)->NewStringUTF(env, "AES/ECB/PKCS7Padding"));
    jclass cipher_class = (*env)->GetObjectClass(env, cipher);
    jint mode = (*env)->GetStaticIntField(env, cipher_class, (*env)->GetStaticFieldID(env, cipher_class, "ENCRYPT_MODE", "I"));
    (*env)->CallVoidMethod(env, cipher, (*env)->GetMethodID(env, cipher_class, "init", "(ILjava/security/Key;)V"), mode, key);
    jbyteArray encrypted = object_call(cipher, "javax/crypto/Cipher", "doFinal", "([B)[B", data);
    CHECK((*env)->GetArrayLength(env, encrypted) == 32);
    jstring base64 = object_call(NULL, "android/util/Base64", "encodeToString", "([BI)Ljava/lang/String;", encrypted, 2);
    CHECK((*env)->GetStringLength(env, base64) == 44);
    return 0;
}

static jint exceptions(JNIEnv *env) {
    CHECK(callInt(env, NULL, "java/lang/Integer", "parseInt", "(Ljava/lang/String;)I", (*env)->NewStringUTF(env, "-12")) == -12);
    jint number = callInt(env, NULL, "java/lang/Integer", "parseInt", "(Ljava/lang/String;)I", (*env)->NewStringUTF(env, "none"));
    if (number != 0 || !(*env)->ExceptionCheck(env)) return __LINE__;
    jthrowable throwable = (*env)->ExceptionOccurred(env);
    (*env)->ExceptionClear(env);
    CHECK((*env)->IsInstanceOf(env, throwable, (*env)->FindClass(env, "java/lang/NumberFormatException")));
    CHECK((*env)->IsInstanceOf(env, throwable, (*env)->FindClass(env, "java/lang/IllegalArgumentException")));
    CHECK(equals(env, object_call(throwable, "java/lang/Throwable", "getMessage", "()Ljava/lang/String;"), "For input string: \"none\""));

    (*env)->ThrowNew(env, (*env)->FindClass(env, "java/io/IOException"), "own");
    throwable = (*env)->ExceptionOccurred(env);
    (*env)->ExceptionClear(env);
    CHECK(equals(env, object_call(throwable, "java/lang/Object", "toString", "()Ljava/lang/String;"), "java.io.IOException: own"));
    return 0;
}

// Native code sees the same phone and the same files.
static jint context(JNIEnv *env) {
    char value[PROP_VALUE_MAX];
    __system_property_get("ro.product.model", value);
    CHECK(equals(env, build_field(env, "android/os/Build", "MODEL"), value));
    __system_property_get("ro.build.version.release", value);
    CHECK(equals(env, build_field(env, "android/os/Build$VERSION", "RELEASE"), value));

    jobject application = object_call(NULL, "android/app/ActivityThread", "currentApplication", "()Landroid/app/Application;");
    jobject again = object_call(application, "android/content/Context", "getApplicationContext", "()Landroid/content/Context;");
    CHECK((*env)->IsSameObject(env, application, again));
    jobject files = object_call(application, "android/content/ContextWrapper", "getFilesDir", "()Ljava/io/File;");
    jstring path = object_call(files, "java/io/File", "getAbsolutePath", "()Ljava/lang/String;");
    const char *chars = (*env)->GetStringUTFChars(env, path, NULL);
    struct stat dir, own;
    CHECK(stat(chars, &dir) == 0 && S_ISDIR(dir.st_mode));
    char name[256];
    snprintf(name, sizeof(name), "%s/new", chars);
    jobject file = new_object(env, "java/io/File", "(Ljava/io/File;Ljava/lang/String;)V", files, (*env)->NewStringUTF(env, "new"));
    CHECK(!callBoolean(env, file, "java/io/File", "exists", "()Z"));
    FILE *fp = fopen(name, "w");
    CHECK(fp != NULL && fclose(fp) == 0);
    CHECK(callBoolean(env, file, "java/io/File", "exists", "()Z"));

    const char *data = strstr(chars, "/com.");
    snprintf(name, sizeof(name), "/data/data%s/new", data); // another name of the directory
    CHECK(stat(name, &own) == 0 && own.st_dev == dir.st_dev && own.st_uid == dir.st_uid);
    snprintf(name, sizeof(name), "/data/user/0%s/other", data);
    CHECK(mkdir(name, 0700) == 0);
    snprintf(name, sizeof(name), "/data/data%s/other", data);
    CHECK(stat(name, &own) == 0 && S_ISDIR(own.st_mode));
    CHECK(remove(name) == 0);
    (*env)->ReleaseStringUTFChars(env, path, chars);

    jobject info = object_call(application, "android/app/Application", "getApplicationInfo", "()Landroid/content/pm/ApplicationInfo;");
    jstring source = string_field(env, info, "sourceDir");
    chars = (*env)->GetStringUTFChars(env, source, NULL);
    CHECK(stat(chars, &own) == 0 && S_ISREG(own.st_mode));
    (*env)->ReleaseStringUTFChars(env, source, chars);
#ifndef __LP64__
    snprintf(name, sizeof(name), "/data/data/com.github.unidbg.noresources/lib/libjava_api.so"); // only these have the link
    CHECK(stat(name, &own) == 0 && S_ISREG(own.st_mode));
#endif
    return 0;
}

// The file of the preferences is the one that a phone has.
static jint preferences(JNIEnv *env) {
    jobject application = object_call(NULL, "android/app/ActivityThread", "currentApplication", "()Landroid/app/Application;");
    jobject prefs = object_call(application, "android/content/Context", "getSharedPreferences", "(Ljava/lang/String;I)Landroid/content/SharedPreferences;", (*env)->NewStringUTF(env, "own"), 0);
    jobject editor = object_call(prefs, "android/content/SharedPreferences", "edit", "()Landroid/content/SharedPreferences$Editor;");
    CHECK((*env)->IsInstanceOf(env, editor, (*env)->FindClass(env, "android/content/SharedPreferences$Editor")));
    jobject same = object_call(editor, "android/content/SharedPreferences$Editor", "putString", "(Ljava/lang/String;Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;",
        (*env)->NewStringUTF(env, "id"), (*env)->NewStringUTF(env, "\"&"));
    CHECK((*env)->IsSameObject(env, same, editor));
    CHECK(callBoolean(env, editor, "android/content/SharedPreferences$Editor", "commit", "()Z"));
    CHECK(equals(env, object_call(prefs, "android/content/SharedPreferences", "getString", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", (*env)->NewStringUTF(env, "id"), NULL), "\"&"));
    const char *path = "/data/data/com.github.unidbg.noresources/shared_prefs/own.xml";
    struct stat st;
    CHECK(stat(path, &st) == 0 && (st.st_mode & 0777) == 0660 && st.st_uid == 10100);
    char text[256] = {0};
    FILE *fp = fopen(path, "r");
    CHECK(fp != NULL && fread(text, 1, sizeof(text) - 1, fp) > 0 && fclose(fp) == 0);
    CHECK(strcmp(text, "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n    <string name=\"id\">&quot;&amp;</string>\n</map>\n") == 0);
    return 0;
}

static jlong millis(const struct timespec *time) {
    return time->tv_sec * 1000LL + time->tv_nsec / 1000000;
}

static jint clocks(JNIEnv *env) {
    struct timespec before, after;
    clock_gettime(CLOCK_REALTIME, &before);
    jlong time = callLong(env, NULL, "java/lang/System", "currentTimeMillis", "()J");
    clock_gettime(CLOCK_REALTIME, &after);
    CHECK(time >= millis(&before) - 1 && time <= millis(&after) + 1);
    clock_gettime(CLOCK_BOOTTIME, &before);
    time = callLong(env, NULL, "android/os/SystemClock", "elapsedRealtime", "()J");
    clock_gettime(CLOCK_BOOTTIME, &after);
    CHECK(time >= millis(&before) && time <= millis(&after));
    return 0;
}

JNIEXPORT jint JNICALL Java_com_github_unidbg_JavaApi_run(JNIEnv *env, jclass cls, jint function, jint how) {
    way = how;
    jint (*functions[])(JNIEnv *) = {sign, exceptions, context, clocks, preferences};
    jint ret = functions[function](env);
    fflush(stdout);
    return ret;
}
