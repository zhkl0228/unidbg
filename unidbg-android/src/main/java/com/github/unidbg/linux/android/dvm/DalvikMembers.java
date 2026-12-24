package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.pointer.UnidbgPointer;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

/**
 * The structures of Dalvik in Android 4.4, sdk 19, 32-bit only.
 * <pre>
 * struct Method {                      // dalvik/vm/oo/Object.h
 *   ClassObject*       clazz;          // stands for the class
 *   u4                 accessFlags;    // static, native and constructor, not the visibility
 *   u2                 methodIndex;    // not known
 *   u2                 registersSize;  // the arguments in a native method, else not known
 *   u2                 outsSize;       // 0 in a native method, else not known
 *   u2                 insSize;        // the arguments, with this and two for a long or double
 *   const char*        name;
 *   DexProto           prototype;      // the dex file stands for the one of the class, the index is not known
 *   const char*        shorty;
 *   const u2*          insns;          // the native function, else stands for the code of the method
 *   int                jniArgInfo;     // not known in a native method, else 0
 *   DalvikBridgeFunc   nativeFunc;     // stands for the function of libdvm.so in a native method, else 0
 *   bool               fastJni;        // 0
 *   bool               noRef;          // whether a native method has no reference among its arguments
 *   bool               shouldTrace;    // 0
 *   const RegisterMap* registerMap;    // 0
 *   bool               inProfile;      // 0
 * };
 * struct Field {
 *   ClassObject*       clazz;          // stands for the class
 *   const char*        name;
 *   const char*        signature;
 *   u4                 accessFlags;    // static, not the visibility
 * };
 * struct StaticField : Field {
 *   JValue             value;          // not known
 * };
 * struct InstField : Field {
 *   int                byteOffset;     // not known
 * };
 * </pre>
 */
final class DalvikMembers extends RuntimeMembers {

    private static final int ACCESS_FLAGS = 0x4;

    private static final int METHOD_METHOD_INDEX = 0x8;
    private static final int METHOD_REGISTERS_SIZE = 0xa;
    private static final int METHOD_OUTS_SIZE = 0xc;
    private static final int METHOD_INS_SIZE = 0xe;
    private static final int METHOD_NAME = 0x10;
    private static final int METHOD_DEX_FILE = 0x14;
    private static final int METHOD_PROTO_INDEX = 0x18;
    private static final int METHOD_SHORTY = 0x1c;
    private static final int METHOD_INSNS = 0x20;
    private static final int METHOD_JNI_ARG_INFO = 0x24;
    private static final int METHOD_NATIVE_FUNC = 0x28;
    private static final int METHOD_NO_REF = 0x2d;
    private static final int METHOD_SIZE = 0x38;

    private static final int FIELD_NAME = 0x4;
    private static final int FIELD_SIGNATURE = 0x8;
    private static final int FIELD_ACCESS_FLAGS = 0xc;
    private static final int FIELD_VALUE = 0x10;
    private static final int STATIC_FIELD_SIZE = 0x18;
    private static final int INSTANCE_FIELD_SIZE = 0x14;

    private final Arena methods = new Arena();
    private final Arena staticFields = new Arena();
    private final Arena instanceFields = new Arena();
    private final Arena stringData = new Arena();

    DalvikMembers(AndroidEmulator emulator) {
        super(emulator);
    }

    @Override
    long addMethod(DvmMethod method, UnidbgPointer fnPtr) {
        String className = method.getDvmClass().getClassName();
        UnidbgPointer pointer = methods.allocate(METHOD_SIZE);
        pointer.setInt(0, classObject(className));
        pointer.setInt(ACCESS_FLAGS, (method.isStatic() ? ACC_STATIC : 0) | (method.isConstructor() ? ACC_CONSTRUCTOR : 0));
        pointer.setShort(METHOD_METHOD_INDEX, (short) UNKNOWN);
        pointer.setShort(METHOD_REGISTERS_SIZE, (short) UNKNOWN);
        pointer.setShort(METHOD_OUTS_SIZE, (short) UNKNOWN);
        pointer.setShort(METHOD_INS_SIZE, argumentsSize(method));
        pointer.setInt(METHOD_NAME, string(method.methodName));
        pointer.setInt(METHOD_DEX_FILE, (int) missing("DexFile of " + className));
        pointer.setInt(METHOD_PROTO_INDEX, UNKNOWN);
        pointer.setInt(METHOD_SHORTY, string(shorty(method)));
        pointer.setInt(METHOD_INSNS, (int) missing("Dalvik code of " + method.getSignature()));
        if (fnPtr != null) {
            registerNative(pointer.peer, method, fnPtr);
        }
        return pointer.peer;
    }

    @Override
    void registerNative(long id, DvmMethod method, UnidbgPointer fnPtr) {
        UnidbgPointer pointer = emulator.getMemory().pointer(id);
        pointer.setInt(ACCESS_FLAGS, pointer.getInt(ACCESS_FLAGS) | ACC_NATIVE);
        pointer.setShort(METHOD_REGISTERS_SIZE, argumentsSize(method));
        pointer.setShort(METHOD_OUTS_SIZE, (short) 0);
        pointer.setPointer(METHOD_INSNS, fnPtr);
        pointer.setInt(METHOD_JNI_ARG_INFO, UNKNOWN);
        pointer.setInt(METHOD_NATIVE_FUNC, (int) missing("dvmCallJNIMethod"));
        pointer.setByte(METHOD_NO_REF, (byte) (shorty(method).indexOf('L', 1) == -1 ? 1 : 0));
    }

    @Override
    long addField(DvmField field) {
        UnidbgPointer pointer = field.isStatic() ? staticFields.allocate(STATIC_FIELD_SIZE) : instanceFields.allocate(INSTANCE_FIELD_SIZE);
        pointer.setInt(0, classObject(field.getDvmClass().getClassName()));
        pointer.setInt(FIELD_NAME, string(field.fieldName));
        pointer.setInt(FIELD_SIGNATURE, string(field.fieldType));
        pointer.setInt(FIELD_ACCESS_FLAGS, field.isStatic() ? ACC_STATIC : 0);
        pointer.setInt(FIELD_VALUE, UNKNOWN);
        if (field.isStatic()) {
            pointer.setInt(FIELD_VALUE + 4, UNKNOWN);
        }
        return pointer.peer;
    }

    private int classObject(String className) {
        return (int) missing("ClassObject of " + className);
    }

    private static short argumentsSize(DvmMethod method) {
        int size = method.isStatic() ? 0 : 1;
        for (Shorty shorty : method.decodeArgsShorty()) {
            size += shorty.getType() == 'J' || shorty.getType() == 'D' ? 2 : 1;
        }
        return (short) size;
    }

    /**
     * @return the type of the result and those of the arguments, an array as L.
     */
    private static String shorty(DvmMethod method) {
        char result = method.args.charAt(method.args.indexOf(')') + 1);
        StringBuilder shorty = new StringBuilder().append(result == '[' ? 'L' : result);
        for (Shorty argument : method.decodeArgsShorty()) {
            shorty.append(argument.getType());
        }
        return shorty.toString();
    }

    private final Map<String, Integer> strings = new HashMap<>();

    /**
     * @return the address of a string, the same for the same string as in a dex file.
     */
    private int string(String value) {
        Integer address = strings.get(value);
        if (address == null) {
            byte[] data = value.getBytes(StandardCharsets.UTF_8);
            UnidbgPointer pointer = stringData.allocate(data.length + 1); // the memory is zero already
            pointer.write(0, data, 0, data.length);
            address = pointer.toIntPeer();
            strings.put(value, address);
        }
        return address;
    }

}
