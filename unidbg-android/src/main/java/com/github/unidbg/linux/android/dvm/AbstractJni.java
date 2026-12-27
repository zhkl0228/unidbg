package com.github.unidbg.linux.android.dvm;

/**
 * Answers what follows from the APK, the system libraries and the process, and calls the methods of Java for real, see
 * {@code AndroidClasses}. Anything else throws an {@link UnsupportedOperationException} with the signature: a harness
 * overrides the method of that name, answers the signature, and leaves the others to super.
 */
public abstract class AbstractJni implements Jni {

    @Override
    public DvmObject<?> getStaticObjectField(BaseVM vm, DvmClass dvmClass, DvmField dvmField) {
        return getStaticObjectField(vm, dvmClass, dvmField.getSignature());
    }

    @Override
    public DvmObject<?> getStaticObjectField(BaseVM vm, DvmClass dvmClass, String signature) {
        return (DvmObject<?>) AndroidClasses.getStaticField(vm, dvmClass, signature);
    }

    @Override
    public boolean getStaticBooleanField(BaseVM vm, DvmClass dvmClass, DvmField dvmField) {
        return getStaticBooleanField(vm, dvmClass, dvmField.getSignature());
    }

    @Override
    public boolean getStaticBooleanField(BaseVM vm, DvmClass dvmClass, String signature) {
        return (Boolean) AndroidClasses.getStaticField(vm, dvmClass, signature);
    }

    @Override
    public byte getStaticByteField(BaseVM vm, DvmClass dvmClass, DvmField dvmField) {
        return getStaticByteField(vm, dvmClass, dvmField.getSignature());
    }

    @Override
    public byte getStaticByteField(BaseVM vm, DvmClass dvmClass, String signature) {
        return (Byte) AndroidClasses.getStaticField(vm, dvmClass, signature);
    }

    @Override
    public int getStaticIntField(BaseVM vm, DvmClass dvmClass, DvmField dvmField) {
        return getStaticIntField(vm, dvmClass, dvmField.getSignature());
    }

    @Override
    public int getStaticIntField(BaseVM vm, DvmClass dvmClass, String signature) {
        return (Integer) AndroidClasses.getStaticField(vm, dvmClass, signature);
    }

    @Override
    public DvmObject<?> getObjectField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField) {
        return getObjectField(vm, dvmObject, dvmField.getSignature());
    }

    @Override
    public DvmObject<?> getObjectField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        return (DvmObject<?>) AndroidClasses.getField(vm, dvmObject, signature);
    }

    @Override
    public boolean callStaticBooleanMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg) {
        return callStaticBooleanMethod(vm, dvmClass, dvmMethod.getSignature(), varArg);
    }

    @Override
    public boolean callStaticBooleanMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        return (Boolean) AndroidClasses.callStatic(vm, dvmClass, signature, varArg);
    }

    @Override
    public boolean callStaticBooleanMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList) {
        return callStaticBooleanMethodV(vm, dvmClass, dvmMethod.getSignature(), vaList);
    }

    @Override
    public boolean callStaticBooleanMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        return (Boolean) AndroidClasses.callStatic(vm, dvmClass, signature, vaList);
    }

    @Override
    public int callStaticIntMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg) {
        return callStaticIntMethod(vm, dvmClass, dvmMethod.getSignature(), varArg);
    }

    @Override
    public int callStaticIntMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        return (Integer) AndroidClasses.callStatic(vm, dvmClass, signature, varArg);
    }

    @Override
    public int callStaticIntMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList) {
        return callStaticIntMethodV(vm, dvmClass, dvmMethod.getSignature(), vaList);
    }

    @Override
    public int callStaticIntMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        return (Integer) AndroidClasses.callStatic(vm, dvmClass, signature, vaList);
    }

    @Override
    public long callLongMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg) {
        return callLongMethod(vm, dvmObject, dvmMethod.getSignature(), varArg);
    }

    @Override
    public long callLongMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        return (Long) AndroidClasses.call(vm, dvmObject, signature, varArg);
    }

    @Override
    public long callLongMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList) {
        return callLongMethodV(vm, dvmObject, dvmMethod.getSignature(), vaList);
    }

    @Override
    public long callLongMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        return (Long) AndroidClasses.call(vm, dvmObject, signature, vaList);
    }

    @Override
    public char callCharMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList) {
        return callCharMethodV(vm, dvmObject, dvmMethod.getSignature(), vaList);
    }

    @Override
    public char callCharMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        return (Character) AndroidClasses.call(vm, dvmObject, signature, vaList);
    }

    @Override
    public float callFloatMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList) {
        return callFloatMethodV(vm, dvmObject, dvmMethod.getSignature(), vaList);
    }

    @Override
    public float callFloatMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        return (Float) AndroidClasses.call(vm, dvmObject, signature, vaList);
    }

    @Override
    public DvmObject<?> callObjectMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList) {
        return callObjectMethodV(vm, dvmObject, dvmMethod.getSignature(), vaList);
    }

    @Override
    public DvmObject<?> callObjectMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        return (DvmObject<?>) AndroidClasses.call(vm, dvmObject, signature, vaList);
    }

    @Override
    public DvmObject<?> callStaticObjectMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg) {
        return callStaticObjectMethod(vm, dvmClass, dvmMethod.getSignature(), varArg);
    }

    @Override
    public DvmObject<?> callStaticObjectMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        return (DvmObject<?>) AndroidClasses.callStatic(vm, dvmClass, signature, varArg);
    }

    @Override
    public DvmObject<?> callStaticObjectMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList) {
        return callStaticObjectMethodV(vm, dvmClass, dvmMethod.getSignature(), vaList);
    }

    @Override
    public DvmObject<?> callStaticObjectMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        return (DvmObject<?>) AndroidClasses.callStatic(vm, dvmClass, signature, vaList);
    }

    @Override
    public byte callByteMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList) {
        return callByteMethodV(vm, dvmObject, dvmMethod.getSignature(), vaList);
    }

    @Override
    public byte callByteMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        return (Byte) AndroidClasses.call(vm, dvmObject, signature, vaList);
    }

    @Override
    public short callShortMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList) {
        return callShortMethodV(vm, dvmObject, dvmMethod.getSignature(), vaList);
    }

    @Override
    public short callShortMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        return (Short) AndroidClasses.call(vm, dvmObject, signature, vaList);
    }

    @Override
    public int callIntMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList) {
        return callIntMethodV(vm, dvmObject, dvmMethod.getSignature(), vaList);
    }

    @Override
    public int callIntMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        return (Integer) AndroidClasses.call(vm, dvmObject, signature, vaList);
    }

    @Override
    public long callStaticLongMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg) {
        return callStaticLongMethod(vm, dvmClass, dvmMethod.getSignature(), varArg);
    }

    @Override
    public long callStaticLongMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        return (Long) AndroidClasses.callStatic(vm, dvmClass, signature, varArg);
    }

    @Override
    public long callStaticLongMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList) {
        return callStaticLongMethodV(vm, dvmClass, dvmMethod.getSignature(), vaList);
    }

    @Override
    public long callStaticLongMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        return (Long) AndroidClasses.callStatic(vm, dvmClass, signature, vaList);
    }

    @Override
    public boolean callBooleanMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg) {
        return callBooleanMethod(vm, dvmObject, dvmMethod.getSignature(), varArg);
    }

    @Override
    public boolean callBooleanMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        return (Boolean) AndroidClasses.call(vm, dvmObject, signature, varArg);
    }

    @Override
    public boolean callBooleanMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList) {
        return callBooleanMethodV(vm, dvmObject, dvmMethod.getSignature(), vaList);
    }

    @Override
    public boolean callBooleanMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        return (Boolean) AndroidClasses.call(vm, dvmObject, signature, vaList);
    }

    @Override
    public byte getByteField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField) {
        return getByteField(vm, dvmObject, dvmField.getSignature());
    }

    @Override
    public byte getByteField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        return (Byte) AndroidClasses.getField(vm, dvmObject, signature);
    }

    @Override
    public int getIntField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField) {
        return getIntField(vm, dvmObject, dvmField.getSignature());
    }

    @Override
    public int getIntField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        return (Integer) AndroidClasses.getField(vm, dvmObject, signature);
    }

    @Override
    public long getLongField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField) {
        return getLongField(vm, dvmObject, dvmField.getSignature());
    }

    @Override
    public long getLongField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        return (Long) AndroidClasses.getField(vm, dvmObject, signature);
    }

    @Override
    public float getFloatField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField) {
        return getFloatField(vm, dvmObject, dvmField.getSignature());
    }

    @Override
    public float getFloatField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        return (Float) AndroidClasses.getField(vm, dvmObject, signature);
    }

    @Override
    public float callStaticFloatMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg) {
        return callStaticFloatMethod(vm, dvmClass, dvmMethod.getSignature(), varArg);
    }

    @Override
    public float callStaticFloatMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        return (Float) AndroidClasses.callStatic(vm, dvmClass, signature, varArg);
    }

    @Override
    public double callStaticDoubleMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg) {
        return callStaticDoubleMethod(vm, dvmClass, dvmMethod.getSignature(), varArg);
    }

    @Override
    public double callStaticDoubleMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        return (Double) AndroidClasses.callStatic(vm, dvmClass, signature, varArg);
    }

    @Override
    public void callStaticVoidMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg) {
        callStaticVoidMethod(vm, dvmClass, dvmMethod.getSignature(), varArg);
    }

    @Override
    public void callStaticVoidMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        AndroidClasses.callStatic(vm, dvmClass, signature, varArg);
    }

    @Override
    public void callStaticVoidMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList) {
        callStaticVoidMethodV(vm, dvmClass, dvmMethod.getSignature(), vaList);
    }

    @Override
    public void callStaticVoidMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        AndroidClasses.callStatic(vm, dvmClass, signature, vaList);
    }

    @Override
    public void setObjectField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField, DvmObject<?> value) {
        setObjectField(vm, dvmObject, dvmField.getSignature(), value);
    }

    @Override
    public void setObjectField(BaseVM vm, DvmObject<?> dvmObject, String signature, DvmObject<?> value) {
        throw new UnsupportedOperationException(signature);
    }

    @Override
    public boolean getBooleanField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField) {
        return getBooleanField(vm, dvmObject, dvmField.getSignature());
    }

    @Override
    public boolean getBooleanField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        return (Boolean) AndroidClasses.getField(vm, dvmObject, signature);
    }

    @Override
    public DvmObject<?> newObject(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg) {
        return newObject(vm, dvmClass, dvmMethod.getSignature(), varArg);
    }

    @Override
    public DvmObject<?> newObject(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        return AndroidClasses.newObject(vm, dvmClass, signature, varArg);
    }

    @Override
    public DvmObject<?> newObjectV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList) {
        return newObjectV(vm, dvmClass, dvmMethod.getSignature(), vaList);
    }

    @Override
    public DvmObject<?> newObjectV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        return AndroidClasses.newObject(vm, dvmClass, signature, vaList);
    }

    @Override
    public DvmObject<?> allocObject(BaseVM vm, DvmClass dvmClass, String signature) {
        return AndroidClasses.allocObject(dvmClass, signature);
    }

    @Override
    public void setIntField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField, int value) {
        setIntField(vm, dvmObject, dvmField.getSignature(), value);
    }

    @Override
    public void setIntField(BaseVM vm, DvmObject<?> dvmObject, String signature, int value) {
        throw new UnsupportedOperationException(signature);
    }

    @Override
    public void setLongField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField, long value) {
        setLongField(vm, dvmObject, dvmField.getSignature(), value);
    }

    @Override
    public void setLongField(BaseVM vm, DvmObject<?> dvmObject, String signature, long value) {
        throw new UnsupportedOperationException(signature);
    }

    @Override
    public void setBooleanField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField, boolean value) {
        setBooleanField(vm, dvmObject, dvmField.getSignature(), value);
    }

    @Override
    public void setBooleanField(BaseVM vm, DvmObject<?> dvmObject, String signature, boolean value) {
        throw new UnsupportedOperationException(signature);
    }

    @Override
    public void setFloatField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField, float value) {
        setFloatField(vm, dvmObject, dvmField.getSignature(), value);
    }

    @Override
    public void setFloatField(BaseVM vm, DvmObject<?> dvmObject, String signature, float value) {
        throw new UnsupportedOperationException(signature);
    }

    @Override
    public void setDoubleField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField, double value) {
        setDoubleField(vm, dvmObject, dvmField.getSignature(), value);
    }

    @Override
    public void setDoubleField(BaseVM vm, DvmObject<?> dvmObject, String signature, double value) {
        throw new UnsupportedOperationException(signature);
    }

    @Override
    public DvmObject<?> callObjectMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg) {
        return callObjectMethod(vm, dvmObject, dvmMethod.getSignature(), varArg);
    }

    @Override
    public DvmObject<?> callObjectMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        return (DvmObject<?>) AndroidClasses.call(vm, dvmObject, signature, varArg);
    }

    @Override
    public int callIntMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg) {
        return callIntMethod(vm, dvmObject, dvmMethod.getSignature(), varArg);
    }

    @Override
    public int callIntMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        return (Integer) AndroidClasses.call(vm, dvmObject, signature, varArg);
    }

    @Override
    public double callDoubleMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg) {
        return callDoubleMethod(vm, dvmObject, dvmMethod.getSignature(), varArg);
    }

    @Override
    public double callDoubleMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        return (Double) AndroidClasses.call(vm, dvmObject, signature, varArg);
    }

    @Override
    public void callVoidMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg) {
        callVoidMethod(vm, dvmObject, dvmMethod.getSignature(), varArg);
    }

    @Override
    public void callVoidMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        AndroidClasses.call(vm, dvmObject, signature, varArg);
    }

    @Override
    public void callVoidMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList) {
        callVoidMethodV(vm, dvmObject, dvmMethod.getSignature(), vaList);
    }

    @Override
    public void callVoidMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        AndroidClasses.call(vm, dvmObject, signature, vaList);
    }

    @Override
    public void setStaticBooleanField(BaseVM vm, DvmClass dvmClass, DvmField dvmField, boolean value) {
        setStaticBooleanField(vm, dvmClass, dvmField.getSignature(), value);
    }

    @Override
    public void setStaticBooleanField(BaseVM vm, DvmClass dvmClass, String signature, boolean value) {
        throw new UnsupportedOperationException(signature);
    }

    @Override
    public void setStaticIntField(BaseVM vm, DvmClass dvmClass, DvmField dvmField, int value) {
        setStaticIntField(vm, dvmClass, dvmField.getSignature(), value);
    }

    @Override
    public void setStaticIntField(BaseVM vm, DvmClass dvmClass, String signature, int value) {
        throw new UnsupportedOperationException(signature);
    }

    public void setStaticObjectField(BaseVM vm, DvmClass dvmClass, DvmField dvmField, DvmObject<?> value){
        setStaticObjectField(vm, dvmClass, dvmField.getSignature(), value);
    }
    public void setStaticObjectField(BaseVM vm, DvmClass dvmClass, String signature, DvmObject<?> value){
        throw new UnsupportedOperationException(signature);
    }

    @Override
    public void setStaticLongField(BaseVM vm, DvmClass dvmClass, DvmField dvmField, long value) {
        setStaticLongField(vm, dvmClass, dvmField.getSignature(), value);
    }

    @Override
    public void setStaticLongField(BaseVM vm, DvmClass dvmClass, String signature, long value) {
        throw new UnsupportedOperationException(signature);
    }

    @Override
    public void setStaticFloatField(BaseVM vm, DvmClass dvmClass, DvmField dvmField, float value) {
        setStaticFloatField(vm, dvmClass, dvmField.getSignature(), value);
    }

    @Override
    public void setStaticFloatField(BaseVM vm, DvmClass dvmClass, String signature, float value) {
        throw new UnsupportedOperationException(signature);
    }

    @Override
    public void setStaticDoubleField(BaseVM vm, DvmClass dvmClass, DvmField dvmField, double value) {
        setStaticDoubleField(vm, dvmClass, dvmField.getSignature(), value);
    }

    @Override
    public void setStaticDoubleField(BaseVM vm, DvmClass dvmClass, String signature, double value) {
        throw new UnsupportedOperationException(signature);
    }

    @Override
    public long getStaticLongField(BaseVM vm, DvmClass dvmClass, DvmField dvmField) {
        return getStaticLongField(vm, dvmClass, dvmField.getSignature());
    }

    @Override
    public long getStaticLongField(BaseVM vm, DvmClass dvmClass, String signature) {
        return (Long) AndroidClasses.getStaticField(vm, dvmClass, signature);
    }

    @Override
    public byte callByteMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg) {
        return callByteMethod(vm, dvmObject, dvmMethod.getSignature(), varArg);
    }

    @Override
    public byte callByteMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        return (Byte) AndroidClasses.call(vm, dvmObject, signature, varArg);
    }

    @Override
    public char callCharMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg) {
        return callCharMethod(vm, dvmObject, dvmMethod.getSignature(), varArg);
    }

    @Override
    public char callCharMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        return (Character) AndroidClasses.call(vm, dvmObject, signature, varArg);
    }

    @Override
    public short callShortMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg) {
        return callShortMethod(vm, dvmObject, dvmMethod.getSignature(), varArg);
    }

    @Override
    public short callShortMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        return (Short) AndroidClasses.call(vm, dvmObject, signature, varArg);
    }

    @Override
    public float callFloatMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg) {
        return callFloatMethod(vm, dvmObject, dvmMethod.getSignature(), varArg);
    }

    @Override
    public float callFloatMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg) {
        return (Float) AndroidClasses.call(vm, dvmObject, signature, varArg);
    }

    @Override
    public double callDoubleMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList) {
        return callDoubleMethodV(vm, dvmObject, dvmMethod.getSignature(), vaList);
    }

    @Override
    public double callDoubleMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList) {
        return (Double) AndroidClasses.call(vm, dvmObject, signature, vaList);
    }

    @Override
    public byte callStaticByteMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg) {
        return callStaticByteMethod(vm, dvmClass, dvmMethod.getSignature(), varArg);
    }

    @Override
    public byte callStaticByteMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        return (Byte) AndroidClasses.callStatic(vm, dvmClass, signature, varArg);
    }

    @Override
    public char callStaticCharMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg) {
        return callStaticCharMethod(vm, dvmClass, dvmMethod.getSignature(), varArg);
    }

    @Override
    public char callStaticCharMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        return (Character) AndroidClasses.callStatic(vm, dvmClass, signature, varArg);
    }

    @Override
    public short callStaticShortMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg) {
        return callStaticShortMethod(vm, dvmClass, dvmMethod.getSignature(), varArg);
    }

    @Override
    public short callStaticShortMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        return (Short) AndroidClasses.callStatic(vm, dvmClass, signature, varArg);
    }

    @Override
    public byte callStaticByteMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList) {
        return callStaticByteMethodV(vm, dvmClass, dvmMethod.getSignature(), vaList);
    }

    @Override
    public byte callStaticByteMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        return (Byte) AndroidClasses.callStatic(vm, dvmClass, signature, vaList);
    }

    @Override
    public char callStaticCharMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList) {
        return callStaticCharMethodV(vm, dvmClass, dvmMethod.getSignature(), vaList);
    }

    @Override
    public char callStaticCharMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        return (Character) AndroidClasses.callStatic(vm, dvmClass, signature, vaList);
    }

    @Override
    public short callStaticShortMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList) {
        return callStaticShortMethodV(vm, dvmClass, dvmMethod.getSignature(), vaList);
    }

    @Override
    public short callStaticShortMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        return (Short) AndroidClasses.callStatic(vm, dvmClass, signature, vaList);
    }

    @Override
    public float callStaticFloatMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList) {
        return callStaticFloatMethodV(vm, dvmClass, dvmMethod.getSignature(), vaList);
    }

    @Override
    public float callStaticFloatMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        return (Float) AndroidClasses.callStatic(vm, dvmClass, signature, vaList);
    }

    @Override
    public double callStaticDoubleMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList) {
        return callStaticDoubleMethodV(vm, dvmClass, dvmMethod.getSignature(), vaList);
    }

    @Override
    public double callStaticDoubleMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
        return (Double) AndroidClasses.callStatic(vm, dvmClass, signature, vaList);
    }

    @Override
    public char getCharField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField) {
        return getCharField(vm, dvmObject, dvmField.getSignature());
    }

    @Override
    public char getCharField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        return (Character) AndroidClasses.getField(vm, dvmObject, signature);
    }

    @Override
    public short getShortField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField) {
        return getShortField(vm, dvmObject, dvmField.getSignature());
    }

    @Override
    public short getShortField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        return (Short) AndroidClasses.getField(vm, dvmObject, signature);
    }

    @Override
    public double getDoubleField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField) {
        return getDoubleField(vm, dvmObject, dvmField.getSignature());
    }

    @Override
    public double getDoubleField(BaseVM vm, DvmObject<?> dvmObject, String signature) {
        return (Double) AndroidClasses.getField(vm, dvmObject, signature);
    }

    @Override
    public void setByteField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField, byte value) {
        setByteField(vm, dvmObject, dvmField.getSignature(), value);
    }

    @Override
    public void setByteField(BaseVM vm, DvmObject<?> dvmObject, String signature, byte value) {
        throw new UnsupportedOperationException(signature);
    }

    @Override
    public void setCharField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField, char value) {
        setCharField(vm, dvmObject, dvmField.getSignature(), value);
    }

    @Override
    public void setCharField(BaseVM vm, DvmObject<?> dvmObject, String signature, char value) {
        throw new UnsupportedOperationException(signature);
    }

    @Override
    public void setShortField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField, short value) {
        setShortField(vm, dvmObject, dvmField.getSignature(), value);
    }

    @Override
    public void setShortField(BaseVM vm, DvmObject<?> dvmObject, String signature, short value) {
        throw new UnsupportedOperationException(signature);
    }

    @Override
    public char getStaticCharField(BaseVM vm, DvmClass dvmClass, DvmField dvmField) {
        return getStaticCharField(vm, dvmClass, dvmField.getSignature());
    }

    @Override
    public char getStaticCharField(BaseVM vm, DvmClass dvmClass, String signature) {
        return (Character) AndroidClasses.getStaticField(vm, dvmClass, signature);
    }

    @Override
    public short getStaticShortField(BaseVM vm, DvmClass dvmClass, DvmField dvmField) {
        return getStaticShortField(vm, dvmClass, dvmField.getSignature());
    }

    @Override
    public short getStaticShortField(BaseVM vm, DvmClass dvmClass, String signature) {
        return (Short) AndroidClasses.getStaticField(vm, dvmClass, signature);
    }

    @Override
    public float getStaticFloatField(BaseVM vm, DvmClass dvmClass, DvmField dvmField) {
        return getStaticFloatField(vm, dvmClass, dvmField.getSignature());
    }

    @Override
    public float getStaticFloatField(BaseVM vm, DvmClass dvmClass, String signature) {
        return (Float) AndroidClasses.getStaticField(vm, dvmClass, signature);
    }

    @Override
    public double getStaticDoubleField(BaseVM vm, DvmClass dvmClass, DvmField dvmField) {
        return getStaticDoubleField(vm, dvmClass, dvmField.getSignature());
    }

    @Override
    public double getStaticDoubleField(BaseVM vm, DvmClass dvmClass, String signature) {
        return (Double) AndroidClasses.getStaticField(vm, dvmClass, signature);
    }

    @Override
    public void setStaticByteField(BaseVM vm, DvmClass dvmClass, DvmField dvmField, byte value) {
        setStaticByteField(vm, dvmClass, dvmField.getSignature(), value);
    }

    @Override
    public void setStaticByteField(BaseVM vm, DvmClass dvmClass, String signature, byte value) {
        throw new UnsupportedOperationException(signature);
    }

    @Override
    public void setStaticCharField(BaseVM vm, DvmClass dvmClass, DvmField dvmField, char value) {
        setStaticCharField(vm, dvmClass, dvmField.getSignature(), value);
    }

    @Override
    public void setStaticCharField(BaseVM vm, DvmClass dvmClass, String signature, char value) {
        throw new UnsupportedOperationException(signature);
    }

    @Override
    public void setStaticShortField(BaseVM vm, DvmClass dvmClass, DvmField dvmField, short value) {
        setStaticShortField(vm, dvmClass, dvmField.getSignature(), value);
    }

    @Override
    public void setStaticShortField(BaseVM vm, DvmClass dvmClass, String signature, short value) {
        throw new UnsupportedOperationException(signature);
    }

    @Override
    public DvmObject<?> toReflectedField(BaseVM vm, DvmClass dvmClass, DvmField dvmField) {
        return toReflectedField(vm, dvmClass, dvmField.getSignature());
    }

    @Override
    public DvmObject<?> toReflectedField(BaseVM vm, DvmClass dvmClass, String signature) {
        return null;
    }

    @Override
    public DvmObject<?> toReflectedMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod) {
        return toReflectedMethod(vm, dvmClass, dvmMethod.getSignature());
    }

    @Override
    public DvmObject<?> toReflectedMethod(BaseVM vm, DvmClass dvmClass, String signature) {
        return null;
    }

    @Override
    public boolean acceptMethod(DvmClass dvmClass, String signature, boolean isStatic) {
        return true;
    }

    @Override
    public boolean acceptField(DvmClass dvmClass, String signature, boolean isStatic) {
        return true;
    }
}
