package com.github.unidbg.linux.android.dvm;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;

public class DvmField {

    private final DvmClass dvmClass;
    final String fieldName;
    final String fieldType;
    private final boolean isStatic;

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

    final String getSignature() {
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

    DvmObject<?> getStaticObjectField() {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().getStaticObjectField(vm, dvmClass, this);
    }

    boolean getStaticBooleanField() {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().getStaticBooleanField(vm, dvmClass, this);
    }

    byte getStaticByteField() {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().getStaticByteField(vm, dvmClass, this);
    }

    int getStaticIntField() {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().getStaticIntField(vm, dvmClass, this);
    }

    DvmObject<?> getObjectField(DvmObject<?> dvmObject) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().getObjectField(vm, dvmObject, this);
    }

    byte getByteField(DvmObject<?> dvmObject) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().getByteField(vm, dvmObject, this);
    }

    int getIntField(DvmObject<?> dvmObject) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().getIntField(vm, dvmObject, this);
    }

    long getLongField(DvmObject<?> dvmObject) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().getLongField(vm, dvmObject, this);
    }

    float getFloatField(DvmObject<?> dvmObject) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().getFloatField(vm, dvmObject, this);
    }

    void setObjectField(DvmObject<?> dvmObject, DvmObject<?> value) {
        BaseVM vm = dvmClass.vm;
        dvmClass.checkJni().setObjectField(vm, dvmObject, this, value);
    }

    int getBooleanField(DvmObject<?> dvmObject) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().getBooleanField(vm, dvmObject, this) ? VM.JNI_TRUE : VM.JNI_FALSE;
    }

    void setIntField(DvmObject<?> dvmObject, int value) {
        BaseVM vm = dvmClass.vm;
        dvmClass.checkJni().setIntField(vm, dvmObject, this, value);
    }
    
    void setLongField(DvmObject<?> dvmObject, long value) {
        BaseVM vm = dvmClass.vm;
        dvmClass.checkJni().setLongField(vm, dvmObject, this, value);
    }

    void setBooleanField(DvmObject<?> dvmObject, boolean value) {
        BaseVM vm = dvmClass.vm;
        dvmClass.checkJni().setBooleanField(vm, dvmObject, this, value);
    }

    void setFloatField(DvmObject<?> dvmObject, float value) {
        BaseVM vm = dvmClass.vm;
        dvmClass.checkJni().setFloatField(vm, dvmObject, this, value);
    }
    
    void setDoubleField(DvmObject<?> dvmObject, double value) {
        BaseVM vm = dvmClass.vm;
        dvmClass.checkJni().setDoubleField(vm, dvmObject, this, value);
    }

    void setStaticObjectField(DvmObject<?> value) {
        BaseVM vm = dvmClass.vm;
        dvmClass.checkJni().setStaticObjectField(vm, dvmClass, this, value);
    }

    void setStaticBooleanField(boolean value) {
        BaseVM vm = dvmClass.vm;
        dvmClass.checkJni().setStaticBooleanField(vm, dvmClass, this, value);
    }

    void setStaticIntField(int value) {
        BaseVM vm = dvmClass.vm;
        dvmClass.checkJni().setStaticIntField(vm, dvmClass, this, value);
    }

    void setStaticLongField(long value) {
        BaseVM vm = dvmClass.vm;
        dvmClass.checkJni().setStaticLongField(vm, dvmClass, this, value);
    }

    void setStaticFloatField(float value) {
        BaseVM vm = dvmClass.vm;
        dvmClass.checkJni().setStaticFloatField(vm, dvmClass, this, value);
    }

    void setStaticDoubleField(double value) {
        BaseVM vm = dvmClass.vm;
        dvmClass.checkJni().setStaticDoubleField(vm, dvmClass, this, value);
    }

    long getStaticLongField() {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().getStaticLongField(vm, dvmClass, this);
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
