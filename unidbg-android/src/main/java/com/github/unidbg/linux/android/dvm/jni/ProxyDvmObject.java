package com.github.unidbg.linux.android.dvm.jni;

import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.StringObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.array.BooleanArray;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.linux.android.dvm.array.CharArray;
import com.github.unidbg.linux.android.dvm.array.DoubleArray;
import com.github.unidbg.linux.android.dvm.array.FloatArray;
import com.github.unidbg.linux.android.dvm.array.IntArray;
import com.github.unidbg.linux.android.dvm.array.LongArray;
import com.github.unidbg.linux.android.dvm.array.ShortArray;

public class ProxyDvmObject extends DvmObject<Object> {

    private static DvmClass getObjectType(VM vm, Class<?> clazz) {
        Class<?> superClass = clazz.getSuperclass();
        DvmClass[] interfaces = new DvmClass[clazz.getInterfaces().length + (superClass == null ? 0 : 1)];
        int i = 0;
        if (superClass != null) {
            interfaces[i++] = getObjectType(vm, superClass);
        }
        for (Class<?> cc : clazz.getInterfaces()) {
            interfaces[i++] = getObjectType(vm, cc);
        }
        return vm.resolveClass(clazz.getName().replace('.', '/'), interfaces);
    }

    /**
     * mapping java object to dvm object
     */
    public static DvmObject<?> createObject(VM vm, Object value) {
        return value == null ? null : createObject(vm, value, value.getClass());
    }

    /**
     * @param type the class that native code sees, unless it is a string, an array or a class
     */
    static DvmObject<?> createObject(VM vm, Object value, Class<?> type) {
        if (value instanceof Class<?>) {
            return getObjectType(vm, (Class<?>) value);
        }
        if (value instanceof DvmObject) {
            return (DvmObject<?>) value;
        }

        if (value instanceof boolean[]) {
            return new BooleanArray(vm, (boolean[]) value);
        }
        if (value instanceof byte[]) {
            return new ByteArray(vm, (byte[]) value);
        }
        if (value instanceof char[]) {
            return new CharArray(vm, (char[]) value);
        }
        if (value instanceof short[]) {
            return new ShortArray(vm, (short[]) value);
        }
        if (value instanceof int[]) {
            return new IntArray(vm, (int[]) value);
        }
        if (value instanceof long[]) {
            return new LongArray(vm, (long[]) value);
        }
        if (value instanceof float[]) {
            return new FloatArray(vm, (float[]) value);
        }
        if (value instanceof double[]) {
            return new DoubleArray(vm, (double[]) value);
        }
        if (value instanceof String) {
            return new StringObject(vm, (String) value);
        }
        Class<?> clazz = value.getClass();
        if (clazz.isArray()) {
            Object[] array = (Object[]) value;
            DvmObject<?>[] dvmArray = new DvmObject[array.length];
            for (int i = 0; i < array.length; i++) {
                dvmArray[i] = createObject(vm, array[i]);
            }
            return ArrayObject.newObjectArray(getObjectType(vm, clazz.getComponentType()), dvmArray);
        }

        return new ProxyDvmObject(getObjectType(vm, type), value);
    }

    private ProxyDvmObject(DvmClass objectType, Object value) {
        super(objectType, value);
    }

}
