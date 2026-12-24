#include <jni.h>
#include <stdarg.h>
#include <string.h>

// Calls the functions of JNINativeInterface for JniFunctionsTest, whose class com.test.JniFunctions has what is looked up
// here. A function returns 0, or the line of what was wrong.

#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)

// More than the registers of either ABI hold, the types mixed.
#define ARGS_SIG "IJFDZBCSLjava/lang/String;JFDDDDDDDDIJ"
#define ARGS(string) 0x11223344, 0x1122334455667788LL, 1.5f, -2.25, JNI_TRUE, (jbyte) -3, (jchar) 0x4e2d, (jshort) -4, \
    string, -5LL, 0.5f, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 0x55667788, 0x99aabbccddeeffLL

static void fill(jvalue *args, jstring string) {
    memset(args, 0xaa, 21 * sizeof(jvalue)); // what a jvalue does not use is not 0
    args[0].i = 0x11223344;
    args[1].j = 0x1122334455667788LL;
    args[2].f = 1.5f;
    args[3].d = -2.25;
    args[4].z = JNI_TRUE;
    args[5].b = -3;
    args[6].c = 0x4e2d;
    args[7].s = -4;
    args[8].l = string;
    args[9].j = -5LL;
    args[10].f = 0.5f;
    for (int i = 0; i < 8; i++) {
        args[11 + i].d = 1.0 + i;
    }
    args[19].i = 0x55667788;
    args[20].j = 0x99aabbccddeeffLL;
}

// The value that the methods of a type return and that its fields are set to.
#define PRIMITIVE_TYPES(X) \
    X(Boolean, jboolean, "Z", JNI_TRUE) \
    X(Byte, jbyte, "B", -7) \
    X(Char, jchar, "C", 0x6587) \
    X(Short, jshort, "S", -300) \
    X(Int, jint, "I", -70000) \
    X(Long, jlong, "J", 0x923456789abcdef0LL) \
    X(Float, jfloat, "F", 3.25f) \
    X(Double, jdouble, "D", -1234.5678)

#define TYPED(Type, type, sig, value) \
static type vcall##Type(JNIEnv *env, int kind, jobject obj, jclass cls, jmethodID id, ...) { \
    va_list args; \
    va_start(args, id); \
    type ret = kind == 0 ? (*env)->Call##Type##MethodV(env, obj, id, args) : \
        kind == 1 ? (*env)->CallNonvirtual##Type##MethodV(env, obj, cls, id, args) : \
        (*env)->CallStatic##Type##MethodV(env, cls, id, args); \
    va_end(args); \
    return ret; \
} \
static jint call##Type(JNIEnv *env, jclass cls, jobject obj, jstring string) { \
    jvalue args[21]; \
    fill(args, string); \
    jmethodID id = (*env)->GetMethodID(env, cls, "call" #Type, "(" ARGS_SIG ")" sig); \
    CHECK((*env)->Call##Type##Method(env, obj, id, ARGS(string)) == (type) value); \
    CHECK(vcall##Type(env, 0, obj, cls, id, ARGS(string)) == (type) value); \
    CHECK((*env)->Call##Type##MethodA(env, obj, id, args) == (type) value); \
    CHECK((*env)->CallNonvirtual##Type##Method(env, obj, cls, id, ARGS(string)) == (type) value); \
    CHECK(vcall##Type(env, 1, obj, cls, id, ARGS(string)) == (type) value); \
    CHECK((*env)->CallNonvirtual##Type##MethodA(env, obj, cls, id, args) == (type) value); \
    id = (*env)->GetStaticMethodID(env, cls, "callStatic" #Type, "(" ARGS_SIG ")" sig); \
    CHECK((*env)->CallStatic##Type##Method(env, cls, id, ARGS(string)) == (type) value); \
    CHECK(vcall##Type(env, 2, obj, cls, id, ARGS(string)) == (type) value); \
    CHECK((*env)->CallStatic##Type##MethodA(env, cls, id, args) == (type) value); \
    return 0; \
} \
static jint field##Type(JNIEnv *env, jclass cls, jobject obj) { \
    jfieldID id = (*env)->GetFieldID(env, cls, "field" #Type, sig); \
    CHECK((*env)->Get##Type##Field(env, obj, id) == 0); \
    (*env)->Set##Type##Field(env, obj, id, (type) value); \
    CHECK((*env)->Get##Type##Field(env, obj, id) == (type) value); \
    id = (*env)->GetStaticFieldID(env, cls, "staticField" #Type, sig); \
    CHECK((*env)->GetStatic##Type##Field(env, cls, id) == 0); \
    (*env)->SetStatic##Type##Field(env, cls, id, (type) value); \
    CHECK((*env)->GetStatic##Type##Field(env, cls, id) == (type) value); \
    return 0; \
} \
static jint array##Type(JNIEnv *env) { \
    type in[3] = {(type) value, (type) 1, (type) value}; \
    type out[4] = {0, 0, 0, 1}; \
    jarray array = (*env)->New##Type##Array(env, 5); \
    CHECK((*env)->GetArrayLength(env, array) == 5); \
    (*env)->Set##Type##ArrayRegion(env, array, 2, 3, in); \
    (*env)->Get##Type##ArrayRegion(env, array, 1, 3, out); \
    CHECK(out[0] == 0 && out[1] == (type) value && out[2] == 1 && out[3] == 1); \
    (*env)->Get##Type##ArrayRegion(env, array, 0, 0, NULL); \
    CHECK(!(*env)->ExceptionCheck(env)); \
    out[0] = 1; \
    (*env)->Get##Type##ArrayRegion(env, array, 3, 3, out); \
    CHECK((*env)->ExceptionCheck(env)); \
    (*env)->ExceptionClear(env); \
    CHECK(out[0] == 1); \
    jboolean copy = 2; \
    type *elements = (*env)->Get##Type##ArrayElements(env, array, &copy); \
    CHECK(copy == JNI_TRUE); \
    CHECK(elements[1] == 0 && elements[2] == (type) value && elements[3] == 1 && elements[4] == (type) value); \
    elements[0] = (type) value; \
    (*env)->Release##Type##ArrayElements(env, array, elements, JNI_COMMIT); \
    (*env)->Get##Type##ArrayRegion(env, array, 0, 2, out); \
    CHECK(out[0] == (type) value && out[1] == 0); \
    elements[1] = 1; \
    (*env)->Release##Type##ArrayElements(env, array, elements, JNI_ABORT); \
    elements = (*env)->GetPrimitiveArrayCritical(env, array, NULL); \
    CHECK(elements[0] == (type) value && elements[1] == 0); \
    elements[1] = 1; \
    (*env)->ReleasePrimitiveArrayCritical(env, array, elements, 0); \
    (*env)->Get##Type##ArrayRegion(env, array, 0, 2, out); \
    CHECK(out[0] == (type) value && out[1] == 1); \
    return 0; \
}
PRIMITIVE_TYPES(TYPED)

#define RUN_CALL(Type, type, sig, value) if ((line = call##Type(env, cls, obj, string)) != 0) return index * 10000 + line; index++;
#define RUN_FIELD(Type, type, sig, value) if ((line = field##Type(env, cls, obj)) != 0) return index * 10000 + line; index++;
#define RUN_ARRAY(Type, type, sig, value) if ((line = array##Type(env)) != 0) return index * 10000 + line; index++;

/** @return 0, or the index of the type * 10000 + the line. */
JNIEXPORT jint JNICALL Java_com_test_JniFunctions_calls(JNIEnv *env, jclass cls, jobject obj, jstring string) {
    jint line;
    jint index = 1;
    PRIMITIVE_TYPES(RUN_CALL)
    return 0;
}

JNIEXPORT jint JNICALL Java_com_test_JniFunctions_fields(JNIEnv *env, jclass cls, jobject obj) {
    jint line;
    jint index = 1;
    PRIMITIVE_TYPES(RUN_FIELD)
    return 0;
}

JNIEXPORT jint JNICALL Java_com_test_JniFunctions_arrays(JNIEnv *env, jclass cls) {
    jint line;
    jint index = 1;
    PRIMITIVE_TYPES(RUN_ARRAY)
    return 0;
}

/** By what it says: with the classes of the host the same String comes back as another object. */
static int is_string(JNIEnv *env, jstring string) {
    char utf[8];
    if (string == NULL || (*env)->GetStringLength(env, string) != 6) {
        return 0;
    }
    (*env)->GetStringUTFRegion(env, string, 0, 6, utf);
    return memcmp(utf, "string", 7) == 0;
}

static jobject vcallObject(JNIEnv *env, int kind, jobject obj, jclass cls, jmethodID id, ...) {
    va_list args;
    va_start(args, id);
    jobject ret = NULL;
    switch (kind) {
        case 0: ret = (*env)->CallObjectMethodV(env, obj, id, args); break;
        case 1: ret = (*env)->CallNonvirtualObjectMethodV(env, obj, cls, id, args); break;
        case 2: ret = (*env)->CallStaticObjectMethodV(env, cls, id, args); break;
        case 3: (*env)->CallVoidMethodV(env, obj, id, args); break;
        case 4: (*env)->CallNonvirtualVoidMethodV(env, obj, cls, id, args); break;
        case 5: (*env)->CallStaticVoidMethodV(env, cls, id, args); break;
    }
    va_end(args);
    return ret;
}

/** The methods return the string, their last argument, and the fields have it. @param string "string" */
JNIEXPORT jint JNICALL Java_com_test_JniFunctions_objects(JNIEnv *env, jclass cls, jobject obj, jstring string) {
    const char *sig = "(JFLjava/lang/String;)Ljava/lang/String;";
    jvalue args[3];
    args[0].j = -1;
    args[1].f = 1.5f;
    args[2].l = string;
    jmethodID id = (*env)->GetMethodID(env, cls, "callObject", sig);
    CHECK(is_string(env, (*env)->CallObjectMethod(env, obj, id, -1LL, 1.5f, string)));
    CHECK(is_string(env, vcallObject(env, 0, obj, cls, id, -1LL, 1.5f, string)));
    CHECK(is_string(env, (*env)->CallObjectMethodA(env, obj, id, args)));
    CHECK(is_string(env, (*env)->CallNonvirtualObjectMethod(env, obj, cls, id, -1LL, 1.5f, string)));
    CHECK(is_string(env, vcallObject(env, 1, obj, cls, id, -1LL, 1.5f, string)));
    CHECK(is_string(env, (*env)->CallNonvirtualObjectMethodA(env, obj, cls, id, args)));
    CHECK((*env)->CallObjectMethod(env, obj, id, -1LL, 1.5f, NULL) == NULL);
    id = (*env)->GetStaticMethodID(env, cls, "callStaticObject", sig);
    CHECK(is_string(env, (*env)->CallStaticObjectMethod(env, cls, id, -1LL, 1.5f, string)));
    CHECK(is_string(env, vcallObject(env, 2, obj, cls, id, -1LL, 1.5f, string)));
    CHECK(is_string(env, (*env)->CallStaticObjectMethodA(env, cls, id, args)));

    jfieldID field = (*env)->GetFieldID(env, cls, "fieldObject", "Ljava/lang/String;");
    CHECK((*env)->GetObjectField(env, obj, field) == NULL);
    (*env)->SetObjectField(env, obj, field, string);
    CHECK(is_string(env, (*env)->GetObjectField(env, obj, field)));
    (*env)->SetObjectField(env, obj, field, NULL);
    CHECK((*env)->GetObjectField(env, obj, field) == NULL);
    field = (*env)->GetStaticFieldID(env, cls, "staticFieldObject", "Ljava/lang/String;");
    (*env)->SetStaticObjectField(env, cls, field, string);
    CHECK(is_string(env, (*env)->GetStaticObjectField(env, cls, field)));
    return 0;
}

/** The methods count their calls, a constructor sets the value of an object. */
JNIEXPORT jint JNICALL Java_com_test_JniFunctions_voids(JNIEnv *env, jclass cls, jobject obj, jstring string) {
    jvalue args[3];
    args[0].i = 5;
    args[1].d = -0.5;
    args[2].l = string;
    jfieldID count = (*env)->GetStaticFieldID(env, cls, "count", "I");
    jmethodID id = (*env)->GetMethodID(env, cls, "callVoid", "(IDLjava/lang/String;)V");
    (*env)->CallVoidMethod(env, obj, id, 5, -0.5, string);
    CHECK((*env)->GetStaticIntField(env, cls, count) == 1);
    vcallObject(env, 3, obj, cls, id, 5, -0.5, string);
    CHECK((*env)->GetStaticIntField(env, cls, count) == 2);
    (*env)->CallVoidMethodA(env, obj, id, args);
    CHECK((*env)->GetStaticIntField(env, cls, count) == 3);
    (*env)->CallNonvirtualVoidMethod(env, obj, cls, id, 5, -0.5, string);
    CHECK((*env)->GetStaticIntField(env, cls, count) == 4);
    vcallObject(env, 4, obj, cls, id, 5, -0.5, string);
    CHECK((*env)->GetStaticIntField(env, cls, count) == 5);
    (*env)->CallNonvirtualVoidMethodA(env, obj, cls, id, args);
    CHECK((*env)->GetStaticIntField(env, cls, count) == 6);
    id = (*env)->GetStaticMethodID(env, cls, "callStaticVoid", "(IDLjava/lang/String;)V");
    (*env)->CallStaticVoidMethod(env, cls, id, 5, -0.5, string);
    CHECK((*env)->GetStaticIntField(env, cls, count) == 7);
    vcallObject(env, 5, obj, cls, id, 5, -0.5, string);
    CHECK((*env)->GetStaticIntField(env, cls, count) == 8);
    (*env)->CallStaticVoidMethodA(env, cls, id, args);
    CHECK((*env)->GetStaticIntField(env, cls, count) == 9);

    jmethodID constructor = (*env)->GetMethodID(env, cls, "<init>", "(IDLjava/lang/String;)V");
    jmethodID value = (*env)->GetMethodID(env, cls, "value", "()Ljava/lang/String;");
    jobject object = (*env)->AllocObject(env, cls);
    (*env)->CallNonvirtualVoidMethod(env, object, cls, constructor, 5, -0.5, string);
    CHECK(is_string(env, (*env)->CallObjectMethod(env, object, value)));
    object = (*env)->AllocObject(env, cls);
    vcallObject(env, 4, object, cls, constructor, 5, -0.5, string);
    CHECK(is_string(env, (*env)->CallObjectMethod(env, object, value)));
    object = (*env)->AllocObject(env, cls);
    (*env)->CallNonvirtualVoidMethodA(env, object, cls, constructor, args);
    CHECK(is_string(env, (*env)->CallObjectMethod(env, object, value)));
    object = (*env)->NewObject(env, cls, constructor, 5, -0.5, string);
    CHECK(is_string(env, (*env)->CallObjectMethod(env, object, value)));
    return 0;
}

/** @param string "a中b文". */
JNIEXPORT jint JNICALL Java_com_test_JniFunctions_strings(JNIEnv *env, jclass cls, jstring string) {
    jboolean copy = 2;
    const jchar *chars = (*env)->GetStringCritical(env, string, &copy);
    CHECK(copy == JNI_TRUE);
    CHECK(chars[0] == 'a' && chars[1] == 0x4e2d && chars[2] == 'b' && chars[3] == 0x6587);
    const jchar *chars2 = (*env)->GetStringChars(env, string, NULL);
    CHECK(chars2 != chars && memcmp(chars, chars2, 8) == 0);
    (*env)->ReleaseStringChars(env, string, chars2);
    (*env)->ReleaseStringCritical(env, string, chars);

    jchar region[4] = {1, 2, 3, 4};
    (*env)->GetStringRegion(env, string, 1, 2, region);
    CHECK(region[0] == 0x4e2d && region[1] == 'b' && region[2] == 3);
    char utf[8];
    memset(utf, 'x', sizeof(utf));
    (*env)->GetStringUTFRegion(env, string, 1, 2, utf);
    CHECK(memcmp(utf, "\xe4\xb8\xad" "b", 4) == 0 && utf[5] == 'x');
    (*env)->GetStringRegion(env, string, 4, 0, NULL);
    CHECK(!(*env)->ExceptionCheck(env));
    (*env)->GetStringRegion(env, string, 3, 2, region);
    CHECK((*env)->ExceptionCheck(env) && region[0] == 0x4e2d);
    jclass exception = (*env)->FindClass(env, "java/lang/StringIndexOutOfBoundsException");
    CHECK((*env)->IsInstanceOf(env, (*env)->ExceptionOccurred(env), exception));
    (*env)->ExceptionClear(env);
    return 0;
}

/** The static methods named after the class return a reflected member. */
JNIEXPORT jint JNICALL Java_com_test_JniFunctions_reflection(JNIEnv *env, jclass cls, jobject obj) {
    jmethodID get = (*env)->GetStaticMethodID(env, cls, "getMethod", "()Ljava/lang/reflect/Method;");
    jobject method = (*env)->CallStaticObjectMethod(env, cls, get);
    jmethodID id = (*env)->FromReflectedMethod(env, method);
    CHECK(id == (*env)->GetMethodID(env, cls, "value", "()Ljava/lang/String;"));
    get = (*env)->GetStaticMethodID(env, cls, "getConstructor", "()Ljava/lang/reflect/Constructor;");
    id = (*env)->FromReflectedMethod(env, (*env)->CallStaticObjectMethod(env, cls, get));
    CHECK(id == (*env)->GetMethodID(env, cls, "<init>", "(IDLjava/lang/String;)V"));
    get = (*env)->GetStaticMethodID(env, cls, "getField", "()Ljava/lang/reflect/Field;");
    jfieldID field = (*env)->FromReflectedField(env, (*env)->CallStaticObjectMethod(env, cls, get));
    CHECK(field == (*env)->GetStaticFieldID(env, cls, "count", "I"));

    // of the host's Java: Integer.parseInt, new Integer(int), Integer.MAX_VALUE
    jclass integer = (*env)->FindClass(env, "java/lang/Integer");
    get = (*env)->GetStaticMethodID(env, cls, "getParseInt", "()Ljava/lang/reflect/Method;");
    id = (*env)->FromReflectedMethod(env, (*env)->CallStaticObjectMethod(env, cls, get));
    CHECK(id == (*env)->GetStaticMethodID(env, integer, "parseInt", "(Ljava/lang/String;)I"));
    get = (*env)->GetStaticMethodID(env, cls, "getIntegerConstructor", "()Ljava/lang/reflect/Constructor;");
    id = (*env)->FromReflectedMethod(env, (*env)->CallStaticObjectMethod(env, cls, get));
    CHECK(id == (*env)->GetMethodID(env, integer, "<init>", "(I)V"));
    get = (*env)->GetStaticMethodID(env, cls, "getMaxValue", "()Ljava/lang/reflect/Field;");
    field = (*env)->FromReflectedField(env, (*env)->CallStaticObjectMethod(env, cls, get));
    CHECK(field == (*env)->GetStaticFieldID(env, integer, "MAX_VALUE", "I"));

    id = (*env)->GetMethodID(env, cls, "value", "()Ljava/lang/String;");
    CHECK(id == (*env)->FromReflectedMethod(env, (*env)->ToReflectedMethod(env, cls, id, JNI_FALSE)));
    field = (*env)->GetFieldID(env, cls, "fieldDouble", "D");
    CHECK(field == (*env)->FromReflectedField(env, (*env)->ToReflectedField(env, cls, field, JNI_FALSE)));
    return 0;
}

static jint registered(JNIEnv *env, jclass cls) {
    return 7;
}

JNIEXPORT jint JNICALL Java_com_test_JniFunctions_others(JNIEnv *env, jclass cls, jobject obj) {
    jclass illegal = (*env)->FindClass(env, "java/lang/IllegalStateException");
    jclass throwable = (*env)->FindClass(env, "java/lang/Throwable");
    (*env)->ExceptionDescribe(env);
    CHECK((*env)->ThrowNew(env, illegal, "what native code throws") == JNI_OK);
    CHECK((*env)->ExceptionCheck(env));
    (*env)->ExceptionDescribe(env);
    CHECK((*env)->IsInstanceOf(env, (*env)->ExceptionOccurred(env), illegal));
    (*env)->ExceptionClear(env);
    CHECK((*env)->ThrowNew(env, illegal, NULL) == JNI_OK);
    (*env)->ExceptionClear(env);

    CHECK((*env)->IsAssignableFrom(env, illegal, throwable));
    CHECK(!(*env)->IsAssignableFrom(env, throwable, illegal));
    CHECK((*env)->IsAssignableFrom(env, illegal, illegal));
    CHECK((*env)->IsAssignableFrom(env, illegal, (*env)->FindClass(env, "java/lang/Object")));

    jobject object = (*env)->AllocObject(env, cls);
    jweak weak = (*env)->NewWeakGlobalRef(env, object);
    CHECK((*env)->GetObjectRefType(env, weak) == JNIWeakGlobalRefType);
    (*env)->DeleteLocalRef(env, object);
    CHECK((*env)->GetObjectRefType(env, weak) == JNIWeakGlobalRefType);
    (*env)->DeleteWeakGlobalRef(env, weak);
    CHECK((*env)->GetObjectRefType(env, weak) == JNIInvalidRefType);
    (*env)->DeleteWeakGlobalRef(env, NULL);

    CHECK((*env)->DefineClass(env, "com/test/Defined", NULL, NULL, 0) == NULL);

    JNINativeMethod method = {"registered", "()I", (void *) registered};
    CHECK((*env)->RegisterNatives(env, cls, &method, 1) == JNI_OK);
    CHECK((*env)->UnregisterNatives(env, cls) == JNI_OK);

    JavaVM *vm;
    JNIEnv *attached = NULL;
    CHECK((*env)->GetJavaVM(env, &vm) == JNI_OK);
    CHECK((*vm)->AttachCurrentThreadAsDaemon(vm, &attached, NULL) == JNI_OK && attached == env);
    return 0;
}

JNIEXPORT jint JNICALL Java_com_test_JniFunctions_missing(JNIEnv *env, jclass cls) {
    jclass error = (*env)->FindClass(env, "java/lang/NoSuchMethodError");
    // Types without parentheses, which a protected library asks for.
    CHECK((*env)->GetMethodID(env, cls, "getDeviceId", "Ljava/lang/String;") == NULL);
    CHECK((*env)->IsInstanceOf(env, (*env)->ExceptionOccurred(env), error));
    (*env)->ExceptionClear(env);
    CHECK((*env)->GetStaticMethodID(env, cls, "getDeviceId", "Ljava/lang/String;") == NULL);
    CHECK((*env)->IsInstanceOf(env, (*env)->ExceptionOccurred(env), error));
    (*env)->ExceptionClear(env);
    return 0;
}

JNIEXPORT jint JNICALL Java_com_test_JniFunctions_throwing(JNIEnv *env, jclass cls, jobject obj) {
    jclass error = (*env)->FindClass(env, "com/test/JniFunctions$Failure");
    CHECK((*env)->CallObjectMethod(env, obj, (*env)->GetMethodID(env, cls, "fail", "()Ljava/lang/String;")) == NULL);
    CHECK((*env)->IsInstanceOf(env, (*env)->ExceptionOccurred(env), error));
    (*env)->ExceptionClear(env);
    CHECK((*env)->CallStaticIntMethod(env, cls, (*env)->GetStaticMethodID(env, cls, "failStatic", "()I")) == 0);
    CHECK((*env)->IsInstanceOf(env, (*env)->ExceptionOccurred(env), error));
    (*env)->ExceptionClear(env);
    CHECK(!(*env)->ExceptionCheck(env));
    return 0;
}

JNIEXPORT jint JNICALL Java_com_test_JniFunctions_entries(JNIEnv *env, jclass cls, jobject map) {
    jclass mapClass = (*env)->FindClass(env, "java/util/Map"), setClass = (*env)->FindClass(env, "java/util/Set");
    jclass iteratorClass = (*env)->FindClass(env, "java/util/Iterator"), entryClass = (*env)->FindClass(env, "java/util/Map$Entry");
    jmethodID hasNext = (*env)->GetMethodID(env, iteratorClass, "hasNext", "()Z");
    jmethodID next = (*env)->GetMethodID(env, iteratorClass, "next", "()Ljava/lang/Object;");
    jmethodID getKey = (*env)->GetMethodID(env, entryClass, "getKey", "()Ljava/lang/Object;");
    jmethodID getValue = (*env)->GetMethodID(env, entryClass, "getValue", "()Ljava/lang/Object;");
    jmethodID getOrDefault = (*env)->GetMethodID(env, mapClass, "getOrDefault", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;");
    jobject set = (*env)->CallObjectMethod(env, map, (*env)->GetMethodID(env, mapClass, "entrySet", "()Ljava/util/Set;"));
    CHECK((*env)->CallIntMethod(env, set, (*env)->GetMethodID(env, setClass, "size", "()I")) == 2);
    jobject iterator = (*env)->CallObjectMethod(env, set, (*env)->GetMethodID(env, setClass, "iterator", "()Ljava/util/Iterator;"));
    jint count = 0;
    while ((*env)->CallBooleanMethod(env, iterator, hasNext)) {
        jobject entry = (*env)->CallObjectMethod(env, iterator, next);
        jstring key = (*env)->CallObjectMethod(env, entry, getKey), value = (*env)->CallObjectMethod(env, entry, getValue);
        CHECK((*env)->GetStringLength(env, key) + 1 == (*env)->GetStringLength(env, value)); // "a": "a1"
        CHECK((*env)->GetStringLength(env, (*env)->CallObjectMethod(env, map, getOrDefault, key, NULL)) == (*env)->GetStringLength(env, value));
        count++;
    }
    CHECK(count == 2);
    return 0;
}

/** What the Jni has the calls of jump run instead of a method of Java. */
JNIEXPORT jint JNICALL Java_com_test_JniFunctions_jumped(JNIEnv *env, jclass cls, jmethodID id, jint a) {
    return a * 2;
}

JNIEXPORT jint JNICALL Java_com_test_JniFunctions_jump(JNIEnv *env, jclass cls, jobject obj) {
    CHECK((*env)->CallStaticIntMethod(env, cls, (*env)->GetStaticMethodID(env, cls, "jumpStatic", "(I)I"), 21) == 42);
    CHECK((*env)->CallIntMethod(env, obj, (*env)->GetMethodID(env, cls, "jump", "(I)I"), 22) == 44);
    return 0;
}

JNIEXPORT void JNICALL Java_com_test_JniFunctions_fatal(JNIEnv *env, jclass cls) {
    (*env)->FatalError(env, "the end");
}
