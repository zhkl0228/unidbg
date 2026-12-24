package com.github.unidbg.linux.android.dvm;

public interface Jni {

    float callStaticFloatMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg);
    float callStaticFloatMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg);

    double callStaticDoubleMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg);
    double callStaticDoubleMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg);

    void callStaticVoidMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg);
    void callStaticVoidMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg);

    void callStaticVoidMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList);
    void callStaticVoidMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList);

    boolean callStaticBooleanMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg);
    boolean callStaticBooleanMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg);

    boolean callStaticBooleanMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList);
    boolean callStaticBooleanMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList);

    int callStaticIntMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg);
    int callStaticIntMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg);

    int callStaticIntMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList);
    int callStaticIntMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList);

    long callStaticLongMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg);
    long callStaticLongMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg);

    long callStaticLongMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList);
    long callStaticLongMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList);

    DvmObject<?> callStaticObjectMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg);
    DvmObject<?> callStaticObjectMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg);

    DvmObject<?> callStaticObjectMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList);
    DvmObject<?> callStaticObjectMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList);

    DvmObject<?> newObject(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg);
    DvmObject<?> newObject(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg);

    DvmObject<?> newObjectV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList);
    DvmObject<?> newObjectV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList);

    DvmObject<?> allocObject(BaseVM vm, DvmClass dvmClass, String signature);

    void callVoidMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg);
    void callVoidMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg);

    void callVoidMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList);
    void callVoidMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList);

    boolean callBooleanMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg);
    boolean callBooleanMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg);

    boolean callBooleanMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList);
    boolean callBooleanMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList);

    int callIntMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg);
    int callIntMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg);

    double callDoubleMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg);
    double callDoubleMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg);

    byte callByteMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList);
    byte callByteMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList);

    short callShortMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList);
    short callShortMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList);

    int callIntMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList);
    int callIntMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList);

    DvmObject<?> callObjectMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg);
    DvmObject<?> callObjectMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg);

    long callLongMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg);
    long callLongMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg);

    long callLongMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList);
    long callLongMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList);

    float callFloatMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList);
    float callFloatMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList);

    DvmObject<?> callObjectMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList);
    DvmObject<?> callObjectMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList);

    boolean getStaticBooleanField(BaseVM vm, DvmClass dvmClass, DvmField dvmField);
    boolean getStaticBooleanField(BaseVM vm, DvmClass dvmClass, String signature);

    byte getStaticByteField(BaseVM vm, DvmClass dvmClass, DvmField dvmField);
    byte getStaticByteField(BaseVM vm, DvmClass dvmClass, String signature);

    int getStaticIntField(BaseVM vm, DvmClass dvmClass, DvmField dvmField);
    int getStaticIntField(BaseVM vm, DvmClass dvmClass, String signature);

    DvmObject<?> getStaticObjectField(BaseVM vm, DvmClass dvmClass, DvmField dvmField);
    DvmObject<?> getStaticObjectField(BaseVM vm, DvmClass dvmClass, String signature);

    boolean getBooleanField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField);
    boolean getBooleanField(BaseVM vm, DvmObject<?> dvmObject, String signature);

    byte getByteField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField);
    byte getByteField(BaseVM vm, DvmObject<?> dvmObject, String signature);

    int getIntField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField);
    int getIntField(BaseVM vm, DvmObject<?> dvmObject, String signature);

    long getLongField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField);
    long getLongField(BaseVM vm, DvmObject<?> dvmObject, String signature);

    float getFloatField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField);
    float getFloatField(BaseVM vm, DvmObject<?> dvmObject, String signature);

    DvmObject<?> getObjectField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField);
    DvmObject<?> getObjectField(BaseVM vm, DvmObject<?> dvmObject, String signature);

    void setBooleanField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField, boolean value);
    void setBooleanField(BaseVM vm, DvmObject<?> dvmObject, String signature, boolean value);

    void setIntField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField, int value);
    void setIntField(BaseVM vm, DvmObject<?> dvmObject, String signature, int value);

    void setFloatField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField, float value);
    void setFloatField(BaseVM vm, DvmObject<?> dvmObject, String signature, float value);

    void setDoubleField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField, double value);
    void setDoubleField(BaseVM vm, DvmObject<?> dvmObject, String signature, double value);

    void setLongField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField, long value);
    void setLongField(BaseVM vm, DvmObject<?> dvmObject, String signature, long value);

    void setObjectField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField, DvmObject<?> value);
    void setObjectField(BaseVM vm, DvmObject<?> dvmObject, String signature, DvmObject<?> value);

    void setStaticBooleanField(BaseVM vm, DvmClass dvmClass, DvmField dvmField, boolean value);
    void setStaticBooleanField(BaseVM vm, DvmClass dvmClass, String signature, boolean value);

    void setStaticIntField(BaseVM vm, DvmClass dvmClass, DvmField dvmField, int value);
    void setStaticIntField(BaseVM vm, DvmClass dvmClass, String signature, int value);

    void setStaticObjectField(BaseVM vm, DvmClass dvmClass, DvmField dvmField, DvmObject<?> value);
    void setStaticObjectField(BaseVM vm, DvmClass dvmClass, String signature, DvmObject<?> value);

    void setStaticLongField(BaseVM vm, DvmClass dvmClass, DvmField dvmField, long value);
    void setStaticLongField(BaseVM vm, DvmClass dvmClass, String signature, long value);

    void setStaticFloatField(BaseVM vm, DvmClass dvmClass, DvmField dvmField, float value);
    void setStaticFloatField(BaseVM vm, DvmClass dvmClass, String signature, float value);

    void setStaticDoubleField(BaseVM vm, DvmClass dvmClass, DvmField dvmField, double value);
    void setStaticDoubleField(BaseVM vm, DvmClass dvmClass, String signature, double value);

    long getStaticLongField(BaseVM vm, DvmClass dvmClass, DvmField dvmField);
    long getStaticLongField(BaseVM vm, DvmClass dvmClass, String signature);

    byte callByteMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg);
    byte callByteMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg);

    char callCharMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg);
    char callCharMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg);

    short callShortMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg);
    short callShortMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg);

    float callFloatMethod(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VarArg varArg);
    float callFloatMethod(BaseVM vm, DvmObject<?> dvmObject, String signature, VarArg varArg);

    double callDoubleMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList);
    double callDoubleMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList);

    byte callStaticByteMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg);
    byte callStaticByteMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg);

    char callStaticCharMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg);
    char callStaticCharMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg);

    short callStaticShortMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg);
    short callStaticShortMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg);

    byte callStaticByteMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList);
    byte callStaticByteMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList);

    char callStaticCharMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList);
    char callStaticCharMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList);

    short callStaticShortMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList);
    short callStaticShortMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList);

    float callStaticFloatMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList);
    float callStaticFloatMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList);

    double callStaticDoubleMethodV(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VaList vaList);
    double callStaticDoubleMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList);

    char getCharField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField);
    char getCharField(BaseVM vm, DvmObject<?> dvmObject, String signature);

    short getShortField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField);
    short getShortField(BaseVM vm, DvmObject<?> dvmObject, String signature);

    double getDoubleField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField);
    double getDoubleField(BaseVM vm, DvmObject<?> dvmObject, String signature);

    void setByteField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField, byte value);
    void setByteField(BaseVM vm, DvmObject<?> dvmObject, String signature, byte value);

    void setCharField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField, char value);
    void setCharField(BaseVM vm, DvmObject<?> dvmObject, String signature, char value);

    void setShortField(BaseVM vm, DvmObject<?> dvmObject, DvmField dvmField, short value);
    void setShortField(BaseVM vm, DvmObject<?> dvmObject, String signature, short value);

    char getStaticCharField(BaseVM vm, DvmClass dvmClass, DvmField dvmField);
    char getStaticCharField(BaseVM vm, DvmClass dvmClass, String signature);

    short getStaticShortField(BaseVM vm, DvmClass dvmClass, DvmField dvmField);
    short getStaticShortField(BaseVM vm, DvmClass dvmClass, String signature);

    float getStaticFloatField(BaseVM vm, DvmClass dvmClass, DvmField dvmField);
    float getStaticFloatField(BaseVM vm, DvmClass dvmClass, String signature);

    double getStaticDoubleField(BaseVM vm, DvmClass dvmClass, DvmField dvmField);
    double getStaticDoubleField(BaseVM vm, DvmClass dvmClass, String signature);

    void setStaticByteField(BaseVM vm, DvmClass dvmClass, DvmField dvmField, byte value);
    void setStaticByteField(BaseVM vm, DvmClass dvmClass, String signature, byte value);

    void setStaticCharField(BaseVM vm, DvmClass dvmClass, DvmField dvmField, char value);
    void setStaticCharField(BaseVM vm, DvmClass dvmClass, String signature, char value);

    void setStaticShortField(BaseVM vm, DvmClass dvmClass, DvmField dvmField, short value);
    void setStaticShortField(BaseVM vm, DvmClass dvmClass, String signature, short value);

    /**
     * @return the java.lang.reflect.Field to pass, null for one whose value is the {@link DvmField}.
     */
    DvmObject<?> toReflectedField(BaseVM vm, DvmClass dvmClass, DvmField dvmField);
    DvmObject<?> toReflectedField(BaseVM vm, DvmClass dvmClass, String signature);

    /**
     * @return the java.lang.reflect.Method or Constructor to pass, null for one whose value is the {@link DvmMethod}.
     */
    DvmObject<?> toReflectedMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod);
    DvmObject<?> toReflectedMethod(BaseVM vm, DvmClass dvmClass, String signature);

    boolean acceptMethod(DvmClass dvmClass, String signature, boolean isStatic);

    boolean acceptField(DvmClass dvmClass, String signature, boolean isStatic);

    char callCharMethodV(BaseVM vm, DvmObject<?> dvmObject, DvmMethod dvmMethod, VaList vaList);
    char callCharMethodV(BaseVM vm, DvmObject<?> dvmObject, String signature, VaList vaList);

}
