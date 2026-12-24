package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.Arm64Hook;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.ArmHook;
import com.github.unidbg.arm.ArmSvc;
import com.github.unidbg.arm.HookStatus;
import com.github.unidbg.arm.NestedRun;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.context.EditableArm32RegisterContext;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.linux.android.dvm.array.BooleanArray;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.linux.android.dvm.array.CharArray;
import com.github.unidbg.linux.android.dvm.array.DoubleArray;
import com.github.unidbg.linux.android.dvm.array.FloatArray;
import com.github.unidbg.linux.android.dvm.array.IntArray;
import com.github.unidbg.linux.android.dvm.array.LongArray;
import com.github.unidbg.linux.android.dvm.array.PrimitiveArray;
import com.github.unidbg.linux.android.dvm.array.ShortArray;
import com.github.unidbg.linux.android.dvm.jni.ProxyReflectedConstructor;
import com.github.unidbg.linux.android.dvm.jni.ProxyReflectedMethod;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;

import java.lang.invoke.MethodType;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

/**
 * The functions of JNINativeInterface that {@link DalvikVM} and {@link DalvikVM64} share. Those that there is one of for each
 * type, to call a method or to use a field or an array, are made in a loop over the types. 32-bit and 64-bit code only differ
 * in where they pass a long, a float and a double.
 */
final class NativeInterface {

    private static final Logger log = LoggerFactory.getLogger(NativeInterface.class);

    /**
     * In the order of the functions in the table. A field cannot be a Void, and the array of a primitive type is no Object.
     */
    private static final String TYPES = "LZBCSIJFDV";
    private static final String[] TYPE_NAMES = {"Object", "Boolean", "Byte", "Char", "Short", "Int", "Long", "Float", "Double", "Void"};

    private enum Kind {
        VIRTUAL(""),
        NONVIRTUAL("Nonvirtual"),
        STATIC("Static");
        private final String name;
        Kind(String name) {
            this.name = name;
        }
    }

    private interface Function {
        long call(RegisterContext context);
    }

    private interface ArgsReader {
        VarArg read(RegisterContext context, DvmMethod method);
    }

    private final AndroidEmulator emulator;
    private final BaseVM vm;
    private final UnidbgPointer table;

    private NativeInterface(AndroidEmulator emulator, BaseVM vm, UnidbgPointer table) {
        this.emulator = emulator;
        this.vm = vm;
        this.table = table;
    }

    static void register(AndroidEmulator emulator, BaseVM vm, UnidbgPointer table) {
        NativeInterface functions = new NativeInterface(emulator, vm, table);
        functions.registerMembers();
        functions.registerArrays();
        functions.registerStrings();
        functions.registerReflection();
        functions.registerExceptions();
        functions.registerClasses();
    }

    private void register(int index, String name, Function function) {
        table.setPointer((long) index * emulator.getPointerSize(), emulator.getSvcMemory().registerSvc(emulator.is64Bit() ? new Arm64Svc(name) {
            @Override
            public long handle(Emulator<?> emulator) {
                return function.call(emulator.getContext());
            }
        } : new ArmSvc(name) {
            @Override
            public long handle(Emulator<?> emulator) {
                return function.call(emulator.getContext());
            }
        }));
    }

    /**
     * A {@link Jni} may throw {@link NestedRun} to have native code answer a call: that runs with the registers of the call,
     * which the Jni changes to what it takes, and returns to the caller.
     */
    private void registerHook(int index, String name, Function function) {
        table.setPointer((long) index * emulator.getPointerSize(), emulator.getSvcMemory().registerSvc(emulator.is64Bit() ? new Arm64Hook(name, false) {
            @Override
            protected HookStatus hook(Emulator<?> emulator) throws NestedRun {
                return HookStatus.LR(emulator, function.call(emulator.getContext()));
            }
        } : new ArmHook(name, false) {
            @Override
            protected HookStatus hook(Emulator<?> emulator) throws NestedRun {
                return HookStatus.LR(emulator, function.call(emulator.getContext()));
            }
        }));
    }

    private void registerMembers() {
        registerCalls(34, Kind.VIRTUAL);
        registerCalls(64, Kind.NONVIRTUAL);
        registerFields(95, Kind.VIRTUAL);
        registerCalls(114, Kind.STATIC);
        registerFields(145, Kind.STATIC);
    }

    private void registerCalls(int index, Kind kind) {
        int argsIndex = getMemberIndex(kind) + 1;
        for (int i = 0; i < TYPES.length(); i++) {
            char type = TYPES.charAt(i);
            String name = "Call" + kind.name + TYPE_NAMES[i] + "Method";
            registerCall(index++, name, kind, type, (context, method) -> ArmVarArg.create(emulator, vm, method, argsIndex));
            registerCall(index++, name + "V", kind, type, (context, method) -> {
                UnidbgPointer va_list = context.getPointerArg(argsIndex);
                return emulator.is64Bit() ? new VaList64(emulator, vm, va_list, method) : new VaList32(emulator, vm, va_list, method);
            });
            registerCall(index++, name + "A", kind, type, (context, method) -> new JValueList(vm, context.getPointerArg(argsIndex), method));
        }
    }

    /**
     * @return the index of the argument that is the jmethodID or the jfieldID.
     */
    private static int getMemberIndex(Kind kind) {
        return kind == Kind.NONVIRTUAL ? 3 : 2; // the class comes between
    }

    private void registerCall(int index, String name, Kind kind, char type, ArgsReader reader) {
        registerHook(index, name, context -> call(context, name, kind, type, reader));
    }

    private long call(RegisterContext context, String name, Kind kind, char type, ArgsReader reader) {
        UnidbgPointer ref = context.getPointerArg(1);
        UnidbgPointer jmethodID = context.getPointerArg(getMemberIndex(kind));
        if (log.isDebugEnabled()) {
            log.debug("{} object={}, jmethodID={}, lr={}", name, ref, jmethodID, context.getLRPointer());
        }
        DvmObject<?> object;
        DvmMethod method;
        if (kind == Kind.STATIC) {
            DvmClass dvmClass = vm.getDvmClass(ref);
            object = dvmClass;
            method = vm.getStaticMethod(ref, dvmClass, jmethodID);
        } else {
            object = vm.getObject(ref);
            method = vm.getMethod(ref, object, jmethodID);
        }
        VarArg varArg = reader.read(context, method);
        Object ret;
        if (kind == Kind.NONVIRTUAL && type == 'V' && method.isConstructor()) { // of an object that AllocObject made
            DvmObject<?> obj = varArg instanceof VaList ? method.newObjectV((VaList) varArg) : method.newObject(varArg);
            object.setValue(obj.value);
            ret = null;
        } else {
            ret = method.call(type, object, varArg);
        }
        if (vm.verbose || vm.verboseMethodOperation) {
            System.out.printf("JNIEnv->%s(%s, %s%s(%s)%s) was called from %s%n", name, object,
                    kind == Kind.NONVIRTUAL ? method.dvmClass.getClassName() + ", " : "", method.methodName, varArg.formatArgs(),
                    type == 'V' ? "" : " => " + format(type, ret), context.getLRPointer());
        }
        return toResult(context, type, ret);
    }

    private static String format(char type, Object value) {
        switch (type) {
            case 'B':
            case 'S':
            case 'I':
                return String.format("0x%x", value);
            case 'J':
                return String.format("0x%xL", value);
            default:
                return String.valueOf(value);
        }
    }

    /**
     * @return what the function returns in the first register, after what it returns elsewhere is there.
     */
    private long toResult(RegisterContext context, char type, Object value) {
        switch (type) {
            case 'L':
                return vm.addLocalObject((DvmObject<?>) value);
            case 'Z':
                return (Boolean) value ? VM.JNI_TRUE : VM.JNI_FALSE;
            case 'C':
                return (Character) value;
            case 'B':
            case 'S':
            case 'I':
                return ((Number) value).longValue();
            case 'J':
                return toResult64(context, (Long) value);
            case 'F': {
                int bits = Float.floatToRawIntBits((Float) value);
                return emulator.is64Bit() ? toVector(context, bits & 0xffffffffL) : bits;
            }
            case 'D': {
                long bits = Double.doubleToRawLongBits((Double) value);
                return emulator.is64Bit() ? toVector(context, bits) : toResult64(context, bits);
            }
            case 'V':
                return 0;
            default:
                throw new IllegalStateException("type=" + type);
        }
    }

    private long toResult64(RegisterContext context, long value) {
        if (emulator.is32Bit()) {
            ((EditableArm32RegisterContext) context).setR1((int) (value >> 32));
        }
        return value;
    }

    private long toVector(RegisterContext context, long bits) {
        byte[] vector = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).putLong(bits).array();
        emulator.getBackend().reg_write_vector(Arm64Const.UC_ARM64_REG_Q0, vector);
        return context.getLongArg(0); // is left as it is
    }

    private void registerFields(int index, Kind kind) {
        int count = TYPES.indexOf('V');
        for (int i = 0; i < count; i++) {
            char type = TYPES.charAt(i);
            String getter = "Get" + kind.name + TYPE_NAMES[i] + "Field";
            register(index + i, getter, context -> accessField(context, getter, kind, type, false));
            String setter = "Set" + kind.name + TYPE_NAMES[i] + "Field";
            register(index + count + i, setter, context -> accessField(context, setter, kind, type, true));
        }
    }

    private long accessField(RegisterContext context, String name, Kind kind, char type, boolean set) {
        UnidbgPointer ref = context.getPointerArg(1);
        UnidbgPointer jfieldID = context.getPointerArg(getMemberIndex(kind));
        if (log.isDebugEnabled()) {
            log.debug("{} object={}, jfieldID={}, lr={}", name, ref, jfieldID, context.getLRPointer());
        }
        DvmObject<?> object;
        DvmField field;
        if (kind == Kind.STATIC) {
            DvmClass dvmClass = vm.getDvmClass(ref);
            object = dvmClass;
            field = vm.getStaticField(ref, dvmClass, jfieldID);
        } else {
            object = vm.getObject(ref);
            field = vm.getField(ref, object, jfieldID);
        }
        Object value;
        if (set) {
            value = getFieldValue(context, type);
            field.set(type, object, value);
        } else {
            value = field.get(type, object);
        }
        if (vm.verbose || vm.verboseFieldOperation) {
            System.out.printf("JNIEnv->%s(%s, %s%s => %s) was called from %s%n", name, object, field.fieldName,
                    type == 'L' ? " " + field.fieldType : "", format(type, value), context.getLRPointer());
        }
        return set ? 0 : toResult(context, type, value);
    }

    /**
     * @return the value to set a field to, the argument after the jfieldID.
     */
    private Object getFieldValue(RegisterContext context, char type) {
        switch (type) {
            case 'L':
                return vm.getObject(context.getPointerArg(3));
            case 'Z':
                return BaseVM.valueOf(context.getIntArg(3) & 0xff);
            case 'B':
                return (byte) context.getIntArg(3);
            case 'C':
                return (char) context.getIntArg(3);
            case 'S':
                return (short) context.getIntArg(3);
            case 'I':
                return context.getIntArg(3);
            case 'J':
                return emulator.is64Bit() ? context.getLongArg(3) : context.getStackPointer().getLong(0);
            case 'F':
                return Float.intBitsToFloat(emulator.is64Bit() ? (int) getVector() : context.getIntArg(3));
            case 'D':
                return emulator.is64Bit() ? Double.longBitsToDouble(getVector()) : context.getStackPointer().getDouble(0);
            default:
                throw new IllegalStateException("type=" + type);
        }
    }

    private long getVector() {
        byte[] vector = emulator.getBackend().reg_read_vector(Arm64Const.UC_ARM64_REG_Q0);
        return ByteBuffer.wrap(vector).order(ByteOrder.LITTLE_ENDIAN).getLong();
    }

    private void registerArrays() {
        for (int i = TYPES.indexOf('Z'); i <= TYPES.indexOf('D'); i++) {
            char type = TYPES.charAt(i);
            String typeName = TYPE_NAMES[i] + "Array";
            String create = "New" + typeName;
            register(174 + i, create, context -> newArray(context, create, type));
            String getElements = "Get" + typeName + "Elements";
            register(182 + i, getElements, context -> getArrayElements(context, getElements));
            String releaseElements = "Release" + typeName + "Elements";
            register(190 + i, releaseElements, context -> releaseArrayElements(context, releaseElements));
            String getRegion = "Get" + typeName + "Region";
            register(198 + i, getRegion, context -> copyArrayRegion(context, getRegion, false));
            String setRegion = "Set" + typeName + "Region";
            register(206 + i, setRegion, context -> copyArrayRegion(context, setRegion, true));
        }
        register(222, "GetPrimitiveArrayCritical", context -> getArrayElements(context, "GetPrimitiveArrayCritical"));
        register(223, "ReleasePrimitiveArrayCritical", context -> releaseArrayElements(context, "ReleasePrimitiveArrayCritical"));
    }

    private long newArray(RegisterContext context, String name, char type) {
        int size = context.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("{} size={}", name, size);
        }
        if (vm.verbose || vm.verboseFieldOperation) {
            System.out.printf("JNIEnv->%s(%d) was called from %s%n", name, size, context.getLRPointer());
        }
        return vm.addLocalObject(createArray(type, size));
    }

    private DvmObject<?> createArray(char type, int size) {
        switch (type) {
            case 'Z':
                return new BooleanArray(vm, new boolean[size]);
            case 'B':
                return new ByteArray(vm, new byte[size]);
            case 'C':
                return new CharArray(vm, new char[size]);
            case 'S':
                return new ShortArray(vm, new short[size]);
            case 'I':
                return new IntArray(vm, new int[size]);
            case 'J':
                return new LongArray(vm, new long[size]);
            case 'F':
                return new FloatArray(vm, new float[size]);
            case 'D':
                return new DoubleArray(vm, new double[size]);
            default:
                throw new IllegalStateException("type=" + type);
        }
    }

    private long getArrayElements(RegisterContext context, String name) {
        PrimitiveArray<?> array = (PrimitiveArray<?>) vm.requireObject(context.getPointerArg(1));
        Pointer isCopy = context.getPointerArg(2);
        if (log.isDebugEnabled()) {
            log.debug("{} array={}, isCopy={}", name, array, isCopy);
        }
        if (vm.verbose || vm.verboseFieldOperation) {
            System.out.printf("JNIEnv->%s(%s) => %s was called from %s%n", name, isCopy != null, array, context.getLRPointer());
        }
        return array._GetArrayCritical(emulator, isCopy).peer;
    }

    private long releaseArrayElements(RegisterContext context, String name) {
        PrimitiveArray<?> array = (PrimitiveArray<?>) vm.requireObject(context.getPointerArg(1));
        Pointer pointer = context.getPointerArg(2);
        int mode = context.getIntArg(3);
        if (log.isDebugEnabled()) {
            log.debug("{} array={}, pointer={}, mode={}", name, array, pointer, mode);
        }
        array._ReleaseArrayCritical(pointer, mode);
        return 0;
    }

    private long copyArrayRegion(RegisterContext context, String name, boolean set) {
        PrimitiveArray<?> array = (PrimitiveArray<?>) vm.requireObject(context.getPointerArg(1));
        int start = context.getIntArg(2);
        int length = context.getIntArg(3);
        Pointer buf = context.getPointerArg(4);
        if (vm.verbose || vm.verboseFieldOperation) {
            System.out.printf("JNIEnv->%s(%s, %d, %d, %s) was called from %s%n", name, array, start, length, buf, context.getLRPointer());
        }
        if (isOutOfBounds(name, start, length, array.length(), "java/lang/ArrayIndexOutOfBoundsException") || length == 0) {
            return 0;
        }
        if (set) {
            array._SetArrayRegion(start, length, buf);
        } else {
            array._GetArrayRegion(start, length, buf);
        }
        if (log.isDebugEnabled()) {
            log.debug("{} array={}, start={}, length={}, buf={}", name, array, start, length, buf);
            if (array instanceof ByteArray) {
                Inspector.inspect(buf.getByteArray(0, Math.min(length, 1024)), name);
            }
        }
        return 0;
    }

    /**
     * As on a device, native code finds the exception pending and its buffer as it was.
     */
    private boolean isOutOfBounds(String name, int start, int length, int size, String exceptionClass) {
        if (start >= 0 && length >= 0 && start <= size - length) {
            return false;
        }
        String message = "offset=" + start + " length=" + length + " size=" + size;
        log.warn("{} throws {}: {}", name, exceptionClass, message);
        vm.throwException(vm.resolveClass(exceptionClass).newObject(message));
        return true;
    }

    private void registerStrings() {
        register(165, "GetStringChars", context -> getStringChars(context, "GetStringChars"));
        register(166, "ReleaseStringChars", context -> releaseStringChars(context, "ReleaseStringChars"));
        register(220, "GetStringRegion", context -> getStringRegion(context, "GetStringRegion", false));
        register(221, "GetStringUTFRegion", context -> getStringRegion(context, "GetStringUTFRegion", true));
        register(224, "GetStringCritical", context -> getStringChars(context, "GetStringCritical"));
        register(225, "ReleaseStringCritical", context -> releaseStringChars(context, "ReleaseStringCritical"));
    }

    private long getStringChars(RegisterContext context, String name) {
        StringObject string = (StringObject) vm.requireObject(context.getPointerArg(1));
        Pointer isCopy = context.getPointerArg(2);
        String value = string.getValue();
        if (log.isDebugEnabled()) {
            log.debug("{} string={}, isCopy={}, lr={}", name, string, isCopy, context.getLRPointer());
        }
        if (vm.verbose || vm.verboseMethodOperation) {
            System.out.printf("JNIEnv->%s(\"%s\") was called from %s%n", name, value, context.getLRPointer());
        }
        if (isCopy != null) {
            isCopy.setByte(0, (byte) VM.JNI_TRUE);
        }
        char[] chars = (value + '\0').toCharArray();
        UnidbgPointer pointer = string.allocateCopy(emulator, chars.length * 2);
        pointer.write(0, chars, 0, chars.length);
        return pointer.peer;
    }

    private long releaseStringChars(RegisterContext context, String name) {
        StringObject string = (StringObject) vm.requireObject(context.getPointerArg(1));
        Pointer pointer = context.getPointerArg(2);
        if (log.isDebugEnabled()) {
            log.debug("{} string={}, pointer={}, lr={}", name, string, pointer, context.getLRPointer());
        }
        string.freeCopy(pointer);
        return 0;
    }

    private long getStringRegion(RegisterContext context, String name, boolean utf) {
        StringObject string = (StringObject) vm.requireObject(context.getPointerArg(1));
        int start = context.getIntArg(2);
        int length = context.getIntArg(3);
        Pointer buf = context.getPointerArg(4);
        String value = string.getValue();
        if (log.isDebugEnabled()) {
            log.debug("{} string={}, start={}, length={}, buf={}, lr={}", name, string, start, length, buf, context.getLRPointer());
        }
        if (vm.verbose || vm.verboseMethodOperation) {
            System.out.printf("JNIEnv->%s(%s) was called from %s%n", name, string, context.getLRPointer());
        }
        if (isOutOfBounds(name, start, length, value.length(), "java/lang/StringIndexOutOfBoundsException") || length == 0 && buf == null) {
            return 0;
        }
        String region = value.substring(start, start + length);
        if (utf) {
            buf.setString(0, region, StandardCharsets.UTF_8.name()); // start and length count chars, not bytes
        } else {
            buf.write(0, region.toCharArray(), 0, length);
        }
        return 0;
    }

    private void registerReflection() {
        register(7, "FromReflectedMethod", context -> {
            DvmObject<?> object = vm.requireObject(context.getPointerArg(1));
            long id = fromReflectedMethod(object);
            if (vm.verbose || vm.verboseMethodOperation) {
                System.out.printf("JNIEnv->FromReflectedMethod(%s) => 0x%x was called from %s%n", object, id, context.getLRPointer());
            }
            return id;
        });
        register(8, "FromReflectedField", context -> {
            DvmObject<?> object = vm.requireObject(context.getPointerArg(1));
            long id = fromReflectedField(object);
            if (vm.verbose || vm.verboseFieldOperation) {
                System.out.printf("JNIEnv->FromReflectedField(%s) => 0x%x was called from %s%n", object, id, context.getLRPointer());
            }
            return id;
        });
        register(9, "ToReflectedMethod", context -> {
            DvmClass dvmClass = vm.requireDvmClass(context.getPointerArg(1));
            DvmMethod method = vm.getReflectedMethod(context.getPointerArg(2));
            if (log.isDebugEnabled()) {
                log.debug("ToReflectedMethod clazz={}, method={}, lr={}", dvmClass, method, context.getLRPointer());
            }
            if (vm.verbose || vm.verboseMethodOperation) {
                System.out.printf("JNIEnv->ToReflectedMethod(%s, \"%s\", %s) was called from %s%n", dvmClass.getClassName(), method.methodName, method.isStatic ? "is static" : "not static", context.getLRPointer());
            }
            return vm.addLocalObject(method.toReflectedMethod());
        });
        register(12, "ToReflectedField", context -> {
            DvmClass dvmClass = vm.requireDvmClass(context.getPointerArg(1));
            DvmField field = vm.getReflectedField(context.getPointerArg(2));
            if (log.isDebugEnabled()) {
                log.debug("ToReflectedField clazz={}, field={}, lr={}", dvmClass, field, context.getLRPointer());
            }
            if (vm.verbose || vm.verboseFieldOperation) {
                System.out.printf("JNIEnv->ToReflectedField(%s, \"%s\", %s) was called from %s%n", dvmClass.getClassName(), field.fieldName, field.isStatic ? "is static" : "not static", context.getLRPointer());
            }
            return vm.addLocalObject(field.toReflectedField());
        });
    }

    /**
     * @param object of the class java.lang.reflect.Method or Constructor.
     */
    private long fromReflectedMethod(DvmObject<?> object) {
        Object value = object.getValue();
        if (value instanceof ProxyReflectedMethod) {
            value = ((ProxyReflectedMethod) value).getMethod();
        } else if (value instanceof ProxyReflectedConstructor) {
            value = ((ProxyReflectedConstructor) value).getConstructor();
        }
        if (value instanceof DvmMethod) {
            DvmMethod method = (DvmMethod) value;
            return getMethodID(method.dvmClass, method.methodName, method.args, method.isStatic);
        }
        if (value instanceof Method) {
            Method method = (Method) value;
            return getMethodID(vm.resolveClass(method.getDeclaringClass().getName()), method.getName(),
                    MethodType.methodType(method.getReturnType(), method.getParameterTypes()).toMethodDescriptorString(), Modifier.isStatic(method.getModifiers()));
        }
        if (value instanceof Constructor) {
            Constructor<?> constructor = (Constructor<?>) value;
            return getMethodID(vm.resolveClass(constructor.getDeclaringClass().getName()), "<init>",
                    MethodType.methodType(void.class, constructor.getParameterTypes()).toMethodDescriptorString(), false);
        }
        throw new BackendException("FromReflectedMethod does not know the method of " + object + ", whose value is " + value +
                ": it should be a java.lang.reflect.Method or Constructor, or the object made with DvmClass.newReflectedMethod");
    }

    private static long getMethodID(DvmClass dvmClass, String name, String args, boolean isStatic) {
        return isStatic ? dvmClass.getStaticMethodID(name, args) : dvmClass.getMethodID(name, args);
    }

    private long fromReflectedField(DvmObject<?> object) {
        Object value = object.getValue();
        if (value instanceof DvmField) {
            DvmField field = (DvmField) value;
            return getFieldID(field.dvmClass, field.fieldName, field.fieldType, field.isStatic);
        }
        if (value instanceof Field) {
            Field field = (Field) value;
            String type = MethodType.methodType(field.getType()).toMethodDescriptorString().substring("()".length());
            return getFieldID(vm.resolveClass(field.getDeclaringClass().getName()), field.getName(), type, Modifier.isStatic(field.getModifiers()));
        }
        throw new BackendException("FromReflectedField does not know the field of " + object + ", whose value is " + value +
                ": it should be a java.lang.reflect.Field, or the object made with DvmClass.newReflectedField");
    }

    private static long getFieldID(DvmClass dvmClass, String name, String type, boolean isStatic) {
        return isStatic ? dvmClass.getStaticFieldID(name, type) : dvmClass.getFieldID(name, type);
    }

    private void registerExceptions() {
        register(14, "ThrowNew", context -> {
            DvmClass dvmClass = vm.requireDvmClass(context.getPointerArg(1));
            Pointer message = context.getPointerArg(2);
            DvmObject<?> throwable = dvmClass.newObject(message == null ? null : message.getString(0));
            log.warn("ThrowNew class={}, message={}, lr={}", dvmClass, throwable.getValue(), context.getLRPointer());
            vm.throwException(throwable);
            return VM.JNI_OK;
        });
        register(16, "ExceptionDescribe", context -> {
            DvmObject<?> throwable = vm.getThrowable();
            if (throwable != null) {
                Object value = throwable.getValue();
                log.warn("ExceptionDescribe {}: {}", vm.getObjectType(throwable).getName(), value, value instanceof Throwable ? (Throwable) value : null);
            }
            return 0;
        });
        register(18, "FatalError", context -> {
            Pointer message = context.getPointerArg(1);
            throw new BackendException("JNI FatalError called: " + (message == null ? null : message.getString(0)));
        });
    }

    private void registerClasses() {
        register(5, "DefineClass", context -> {
            Pointer name = context.getPointerArg(1);
            log.warn("JNI DefineClass is not supported, as on Android: name={}, lr={}", name == null ? null : name.getString(0), context.getLRPointer());
            return VM.JNI_NULL;
        });
        register(10, "GetSuperclass", context -> {
            DvmClass dvmClass = vm.requireDvmClass(context.getPointerArg(1));
            if (vm.verbose || vm.verboseMethodOperation) {
                System.out.printf("JNIEnv->GetSuperClass(%s) was called from %s%n", dvmClass, context.getLRPointer());
            }
            if ("java/lang/Object".equals(dvmClass.getClassName())) {
                return VM.JNI_NULL;
            }
            DvmClass superClass = dvmClass.getSuperclass();
            if (log.isDebugEnabled()) {
                log.debug("GetSuperclass class={}, superClass={}", dvmClass, superClass == null ? "not declared, java/lang/Object" : superClass);
            }
            return (superClass == null ? vm.resolveClass("java/lang/Object") : superClass).hashCode() & 0xffffffffL;
        });
        register(11, "IsAssignableFrom", context -> {
            DvmClass from = vm.requireDvmClass(context.getPointerArg(1));
            DvmClass to = vm.requireDvmClass(context.getPointerArg(2));
            boolean flag = from.isInstance(to);
            if (log.isDebugEnabled()) {
                log.debug("IsAssignableFrom from={}, to={}, flag={}", from, to, flag);
            }
            return flag ? VM.JNI_TRUE : VM.JNI_FALSE;
        });
        register(216, "UnregisterNatives", context -> {
            DvmClass dvmClass = vm.requireDvmClass(context.getPointerArg(1));
            if (vm.verbose || vm.verboseFieldOperation) {
                System.out.printf("JNIEnv->UnregisterNatives(%s) was called from %s%n", dvmClass.getClassName(), context.getLRPointer());
            }
            dvmClass.unregisterNatives();
            return VM.JNI_OK;
        });
        register(227, "DeleteWeakGlobalRef", context -> {
            UnidbgPointer object = context.getPointerArg(1);
            if (log.isDebugEnabled()) {
                log.debug("DeleteWeakGlobalRef object={}", object);
            }
            BaseVM.ObjRef ref = object == null ? null : vm.deleteWeakGlobalRef(object.toIntPeer());
            if (vm.verbose) {
                System.out.printf("JNIEnv->DeleteWeakGlobalRef(%s) was called from %s%n", ref == null ? object : ref, context.getLRPointer());
            }
            return 0;
        });
    }

}
