package com.github.unidbg.art;

import com.github.unidbg.CallResult;
import com.github.unidbg.pointer.UnidbgPointer;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

/**
 * The functions of JNI that the runtime in the guest has, called from here. A reference is a number, 0 for null.
 */
final class JniEnv {

    // Where the functions are in the table of jni.h
    private static final int FIND_CLASS = 6;
    private static final int FROM_REFLECTED_METHOD = 7, TO_REFLECTED_METHOD = 9;
    private static final int THROW = 13, THROW_NEW = 14, EXCEPTION_OCCURRED = 15, EXCEPTION_CLEAR = 17;
    private static final int PUSH_LOCAL_FRAME = 19, POP_LOCAL_FRAME = 20;
    private static final int NEW_GLOBAL_REF = 21, DELETE_GLOBAL_REF = 22, IS_SAME_OBJECT = 24;
    private static final int NEW_OBJECT_A = 30, GET_OBJECT_CLASS = 31, IS_INSTANCE_OF = 32;
    private static final int GET_METHOD_ID = 33, CALL_OBJECT_METHOD_A = 36, CALL_NONVIRTUAL_OBJECT_METHOD_A = 66;
    private static final int GET_FIELD_ID = 94, GET_OBJECT_FIELD = 95, SET_OBJECT_FIELD = 104;
    private static final int GET_STATIC_METHOD_ID = 113, CALL_STATIC_OBJECT_METHOD_A = 116;
    private static final int GET_STATIC_FIELD_ID = 144, GET_STATIC_OBJECT_FIELD = 145, SET_STATIC_OBJECT_FIELD = 154;
    private static final int NEW_STRING = 163, GET_STRING_LENGTH = 164, GET_STRING_REGION = 220;
    private static final int GET_ARRAY_LENGTH = 171, NEW_OBJECT_ARRAY = 172, GET_OBJECT_ARRAY_ELEMENT = 173, SET_OBJECT_ARRAY_ELEMENT = 174;
    private static final int NEW_BOOLEAN_ARRAY = 175, GET_BOOLEAN_ARRAY_REGION = 199, SET_BOOLEAN_ARRAY_REGION = 207;

    /**
     * The order in which the table has a function for each type.
     */
    private static final String TYPES = "LZBCSIJFDV";

    private final ArtRuntime runtime;
    private final UnidbgPointer env;
    private final UnidbgPointer functions;

    /**
     * @param env of a thread
     */
    JniEnv(ArtRuntime runtime, UnidbgPointer env) {
        this.runtime = runtime;
        this.env = env;
        this.functions = env.getPointer(0);
    }

    /**
     * @return the art::Thread that has the environment, see JNIEnvExt in runtime/jni/jni_env_ext.h
     */
    UnidbgPointer getThread() {
        return env.getPointer(ArtRuntime.POINTER_SIZE);
    }

    private static int typeIndex(char type) {
        return TYPES.indexOf(type == '[' ? 'L' : type);
    }

    private CallResult call(int function, Object... args) {
        Object[] arguments = new Object[args.length + 1];
        arguments[0] = env;
        System.arraycopy(args, 0, arguments, 1, args.length);
        return runtime.callFunction("The function " + function + " of JNI", functions.getPointer((long) function * ArtRuntime.POINTER_SIZE).peer, arguments);
    }

    /**
     * What the calls until {@link #popLocalFrame()} give is gone then.
     */
    void pushLocalFrame() {
        call(PUSH_LOCAL_FRAME, 16);
    }

    void popLocalFrame() {
        call(POP_LOCAL_FRAME, 0L);
    }

    long newGlobalRef(long object) {
        return call(NEW_GLOBAL_REF, object).longValue();
    }

    void deleteGlobalRef(long object) {
        call(DELETE_GLOBAL_REF, object);
    }

    boolean isSameObject(long object, long other) {
        return call(IS_SAME_OBJECT, object, other).intValue() != 0;
    }

    boolean isInstanceOf(long object, long clazz) {
        return call(IS_INSTANCE_OF, object, clazz).intValue() != 0;
    }

    void throwObject(long throwable) {
        call(THROW, throwable);
    }

    void throwNew(long clazz, String message) {
        call(THROW_NEW, clazz, message);
    }

    /**
     * @return what was thrown and not caught, 0 for nothing. It is not there any more afterwards
     */
    long takeException() {
        long throwable = call(EXCEPTION_OCCURRED).longValue();
        if (throwable != 0) {
            call(EXCEPTION_CLEAR);
        }
        return throwable;
    }

    /**
     * @param name with slashes, or the descriptor of an array
     */
    long findClass(String name) {
        return call(FIND_CLASS, name).longValue();
    }

    long getObjectClass(long object) {
        return call(GET_OBJECT_CLASS, object).longValue();
    }

    long getMethodId(long clazz, boolean isStatic, String name, String signature) {
        return call(isStatic ? GET_STATIC_METHOD_ID : GET_METHOD_ID, clazz, name, signature).longValue();
    }

    long getFieldId(long clazz, boolean isStatic, String name, String type) {
        return call(isStatic ? GET_STATIC_FIELD_ID : GET_FIELD_ID, clazz, name, type).longValue();
    }

    long fromReflectedMethod(long method) {
        return call(FROM_REFLECTED_METHOD, method).longValue();
    }

    long toReflectedMethod(long clazz, long method, boolean isStatic) {
        return call(TO_REFLECTED_METHOD, clazz, method, isStatic).longValue();
    }

    /**
     * Calls the very method, not that of a subclass which overrides it.
     *
     * @param type of the result
     */
    CallResult callNonvirtualMethod(long target, long clazz, long method, char type, long[] args) {
        return call(CALL_NONVIRTUAL_OBJECT_METHOD_A + typeIndex(type) * 3, target, clazz, method, toValues(args));
    }

    /**
     * @param target the class for a static method
     * @param type   of the result
     */
    CallResult callMethod(long target, boolean isStatic, long method, char type, long[] args) {
        return call((isStatic ? CALL_STATIC_OBJECT_METHOD_A : CALL_OBJECT_METHOD_A) + typeIndex(type) * 3, target, method, toValues(args));
    }

    long newObject(long clazz, long constructor, long[] args) {
        return call(NEW_OBJECT_A, clazz, constructor, toValues(args)).longValue();
    }

    private static byte[] toValues(long[] args) {
        ByteBuffer values = ByteBuffer.allocate(args.length * Long.BYTES).order(ByteOrder.LITTLE_ENDIAN);
        values.asLongBuffer().put(args);
        return values.array();
    }

    CallResult getField(long target, boolean isStatic, long field, char type) {
        return call((isStatic ? GET_STATIC_OBJECT_FIELD : GET_OBJECT_FIELD) + typeIndex(type), target, field);
    }

    /**
     * @param value a reference for an object
     */
    void setField(long target, boolean isStatic, long field, char type, Object value) {
        call((isStatic ? SET_STATIC_OBJECT_FIELD : SET_OBJECT_FIELD) + typeIndex(type), target, field, value);
    }

    long newString(String value) {
        return call(NEW_STRING, value.getBytes(StandardCharsets.UTF_16LE), value.length()).longValue();
    }

    String getString(long string) {
        int length = call(GET_STRING_LENGTH, string).intValue();
        byte[] value = new byte[length * Character.BYTES];
        call(GET_STRING_REGION, string, 0, length, value);
        return new String(value, StandardCharsets.UTF_16LE);
    }

    int getArrayLength(long array) {
        return call(GET_ARRAY_LENGTH, array).intValue();
    }

    long newObjectArray(int length, long elementClass) {
        return call(NEW_OBJECT_ARRAY, length, elementClass, 0L).longValue();
    }

    long getObjectArrayElement(long array, int index) {
        return call(GET_OBJECT_ARRAY_ELEMENT, array, index).longValue();
    }

    void setObjectArrayElement(long array, int index, long value) {
        call(SET_OBJECT_ARRAY_ELEMENT, array, index, value);
    }

    long newPrimitiveArray(char type, int length) {
        return call(NEW_BOOLEAN_ARRAY - 1 + typeIndex(type), length).longValue();
    }

    void getArrayRegion(long array, char type, int length, byte[] elements) {
        call(GET_BOOLEAN_ARRAY_REGION - 1 + typeIndex(type), array, 0, length, elements);
    }

    void setArrayRegion(long array, char type, int length, byte[] elements) {
        call(SET_BOOLEAN_ARRAY_REGION - 1 + typeIndex(type), array, 0, length, elements);
    }

}
