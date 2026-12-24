package com.github.unidbg.linux.android.dvm;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;

public class DvmField {

    final DvmClass dvmClass;
    final String fieldName;
    final String fieldType;
    final boolean isStatic;

    DvmField(DvmClass dvmClass, String fieldName, String fieldType, boolean isStatic) {
        this.dvmClass = dvmClass;
        this.fieldName = fieldName;
        this.fieldType = fieldType;
        this.isStatic = isStatic;
    }

    public DvmClass getDvmClass() {
        return dvmClass;
    }

    public String getFieldName() {
        return fieldName;
    }

    public String getFieldType() {
        return fieldType;
    }

    public boolean isStatic() {
        return isStatic;
    }

    private volatile String signatureCache;

    public final String getSignature() {
        String signature = signatureCache;
        if (signature != null) {
            return signature;
        }
        signature = dvmClass.getClassName() + "->" + fieldName + ":" + fieldType;
        // Custom DvmClass implementations may return changing class names.
        if (dvmClass.getClass() == DvmClass.class && dvmClass.vm != null &&
                dvmClass.vm.reserveSignatureCache(signature)) {
            signatureCache = signature;
        }
        return signature;
    }

    private Shorty shortyCache;

    public final Shorty decodeShorty() {
        if (shortyCache == null) {
            shortyCache = Shorty.parse(getFieldType())[0];
        }
        return shortyCache;
    }

    /**
     * Read the field from the {@link Jni}, which has a method for each type.
     * @return the boxed value
     */
    final Object get(char type, DvmObject<?> object) {
        Jni jni = dvmClass.checkJni();
        return isStatic ? getStatic(jni, type) : get(jni, type, object);
    }

    private Object get(Jni jni, char type, DvmObject<?> object) {
        BaseVM vm = dvmClass.vm;
        switch (type) {
            case 'L':
                return jni.getObjectField(vm, object, this);
            case 'Z':
                return jni.getBooleanField(vm, object, this);
            case 'B':
                return jni.getByteField(vm, object, this);
            case 'C':
                return jni.getCharField(vm, object, this);
            case 'S':
                return jni.getShortField(vm, object, this);
            case 'I':
                return jni.getIntField(vm, object, this);
            case 'J':
                return jni.getLongField(vm, object, this);
            case 'F':
                return jni.getFloatField(vm, object, this);
            case 'D':
                return jni.getDoubleField(vm, object, this);
            default:
                throw new IllegalStateException("type=" + type);
        }
    }

    private Object getStatic(Jni jni, char type) {
        BaseVM vm = dvmClass.vm;
        switch (type) {
            case 'L':
                return jni.getStaticObjectField(vm, dvmClass, this);
            case 'Z':
                return jni.getStaticBooleanField(vm, dvmClass, this);
            case 'B':
                return jni.getStaticByteField(vm, dvmClass, this);
            case 'C':
                return jni.getStaticCharField(vm, dvmClass, this);
            case 'S':
                return jni.getStaticShortField(vm, dvmClass, this);
            case 'I':
                return jni.getStaticIntField(vm, dvmClass, this);
            case 'J':
                return jni.getStaticLongField(vm, dvmClass, this);
            case 'F':
                return jni.getStaticFloatField(vm, dvmClass, this);
            case 'D':
                return jni.getStaticDoubleField(vm, dvmClass, this);
            default:
                throw new IllegalStateException("type=" + type);
        }
    }

    /**
     * Write the field through the {@link Jni}.
     * @param value boxed
     */
    final void set(char type, DvmObject<?> object, Object value) {
        Jni jni = dvmClass.checkJni();
        if (isStatic) {
            setStatic(jni, type, value);
        } else {
            set(jni, type, object, value);
        }
    }

    private void set(Jni jni, char type, DvmObject<?> object, Object value) {
        BaseVM vm = dvmClass.vm;
        switch (type) {
            case 'L':
                jni.setObjectField(vm, object, this, (DvmObject<?>) value);
                break;
            case 'Z':
                jni.setBooleanField(vm, object, this, (Boolean) value);
                break;
            case 'B':
                jni.setByteField(vm, object, this, (Byte) value);
                break;
            case 'C':
                jni.setCharField(vm, object, this, (Character) value);
                break;
            case 'S':
                jni.setShortField(vm, object, this, (Short) value);
                break;
            case 'I':
                jni.setIntField(vm, object, this, (Integer) value);
                break;
            case 'J':
                jni.setLongField(vm, object, this, (Long) value);
                break;
            case 'F':
                jni.setFloatField(vm, object, this, (Float) value);
                break;
            case 'D':
                jni.setDoubleField(vm, object, this, (Double) value);
                break;
            default:
                throw new IllegalStateException("type=" + type);
        }
    }

    private void setStatic(Jni jni, char type, Object value) {
        BaseVM vm = dvmClass.vm;
        switch (type) {
            case 'L':
                jni.setStaticObjectField(vm, dvmClass, this, (DvmObject<?>) value);
                break;
            case 'Z':
                jni.setStaticBooleanField(vm, dvmClass, this, (Boolean) value);
                break;
            case 'B':
                jni.setStaticByteField(vm, dvmClass, this, (Byte) value);
                break;
            case 'C':
                jni.setStaticCharField(vm, dvmClass, this, (Character) value);
                break;
            case 'S':
                jni.setStaticShortField(vm, dvmClass, this, (Short) value);
                break;
            case 'I':
                jni.setStaticIntField(vm, dvmClass, this, (Integer) value);
                break;
            case 'J':
                jni.setStaticLongField(vm, dvmClass, this, (Long) value);
                break;
            case 'F':
                jni.setStaticFloatField(vm, dvmClass, this, (Float) value);
                break;
            case 'D':
                jni.setStaticDoubleField(vm, dvmClass, this, (Double) value);
                break;
            default:
                throw new IllegalStateException("type=" + type);
        }
    }

    final DvmObject<?> toReflectedField() {
        BaseVM vm = dvmClass.vm;
        DvmObject<?> object = dvmClass.checkJni().toReflectedField(vm, dvmClass, this);
        return object == null ? newReflectedField() : object;
    }

    /**
     * @return a java.lang.reflect.Field whose value is this.
     */
    final DvmObject<?> newReflectedField() {
        return dvmClass.vm.resolveClass("java/lang/reflect/Field").newObject(this);
    }

    public Field filed;

    public void setFiled(Field filed) {
        filed.setAccessible(true);
        if (Modifier.isStatic(filed.getModifiers()) ^ isStatic) {
            throw new IllegalStateException(toString());
        }
        this.filed = filed;
    }

    @Override
    public String toString() {
        return getSignature();
    }
}
