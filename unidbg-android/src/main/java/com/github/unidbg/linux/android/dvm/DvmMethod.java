package com.github.unidbg.linux.android.dvm;

import java.lang.reflect.AccessibleObject;
import java.lang.reflect.Member;
import java.lang.reflect.Modifier;
import java.util.UUID;

public class DvmMethod {

    private final DvmClass dvmClass;
    final String methodName;
    final String args;
    final boolean isStatic;

    DvmMethod(DvmClass dvmClass, String methodName, String args, boolean isStatic) {
        this.dvmClass = dvmClass;
        this.methodName = methodName;
        this.args = args;
        this.isStatic = isStatic;
    }

    public boolean isConstructor() {
        return "<init>".equals(methodName);
    }

    public DvmClass getDvmClass() {
        return dvmClass;
    }

    public String getMethodName() {
        // bug fix for android UUID.createString
        if (UUID.class.getName().equals(dvmClass.getName()) && "createString".equals(methodName)) {
            return "toString";
        }
        return methodName;
    }

    public String getArgs() {
        return args;
    }

    private volatile String signatureCache;

    public final String getSignature() {
        String signature = signatureCache;
        if (signature != null) {
            return signature;
        }
        signature = dvmClass.getClassName() + "->" + methodName + args;
        // Custom DvmClass implementations may return changing class names.
        if (dvmClass.getClass() == DvmClass.class && dvmClass.vm != null &&
                dvmClass.vm.reserveSignatureCache(signature)) {
            signatureCache = signature;
        }
        return signature;
    }

    public boolean isStatic() {
        return isStatic;
    }

    DvmObject<?>  callStaticObjectMethod(VarArg varArg) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callStaticObjectMethod(vm, dvmClass, this, varArg);
    }

    DvmObject<?>  callStaticObjectMethodV(VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callStaticObjectMethodV(vm, dvmClass, this, vaList);
    }

    DvmObject<?>  callStaticObjectMethodA(VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callStaticObjectMethodV(vm, dvmClass, this, vaList);
    }

    DvmObject<?>  callObjectMethod(DvmObject<?>  dvmObject, VarArg varArg) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callObjectMethod(vm, dvmObject, this, varArg);
    }

    long callLongMethodA(DvmObject<?> dvmObject, VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callLongMethodV(vm, dvmObject, this, vaList);
    }

    long callLongMethod(DvmObject<?>  dvmObject, VarArg varArg) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callLongMethod(vm, dvmObject, this, varArg);
    }

    long callLongMethodV(DvmObject<?>  dvmObject, VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callLongMethodV(vm, dvmObject, this, vaList);
    }

    DvmObject<?>  callObjectMethodV(DvmObject<?>  dvmObject, VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callObjectMethodV(vm, dvmObject, this, vaList);
    }

    DvmObject<?>  callObjectMethodA(DvmObject<?>  dvmObject, VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callObjectMethodV(vm, dvmObject, this, vaList);
    }

    byte callByteMethodV(DvmObject<?>  dvmObject, VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callByteMethodV(vm, dvmObject, this, vaList);
    }

    short callShortMethodV(DvmObject<?>  dvmObject, VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callShortMethodV(vm, dvmObject, this, vaList);
    }

    int callIntMethodV(DvmObject<?>  dvmObject, VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callIntMethodV(vm, dvmObject, this, vaList);
    }

    boolean callBooleanMethod(DvmObject<?>  dvmObject, VarArg varArg) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callBooleanMethod(vm, dvmObject, this, varArg);
    }

    boolean callBooleanMethodV(DvmObject<?>  dvmObject, VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callBooleanMethodV(vm, dvmObject, this, vaList);
    }

    boolean callBooleanMethodA(DvmObject<?>  dvmObject, VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callBooleanMethodV(vm, dvmObject, this, vaList);
    }

    int callIntMethod(DvmObject<?>  dvmObject, VarArg varArg) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callIntMethod(vm, dvmObject, this, varArg);
    }

    int callIntMethodA(DvmObject<?>  dvmObject, VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callIntMethodV(vm, dvmObject, this, vaList);
    }

    double callDoubleMethod(DvmObject<?>  dvmObject, VarArg varArg) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callDoubleMethod(vm, dvmObject, this, varArg);
    }

    char callCharMethodV(DvmObject<?>  dvmObject, VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callCharMethodV(vm, dvmObject, this, vaList);
    }

    void callVoidMethod(DvmObject<?>  dvmObject, VarArg varArg) {
        BaseVM vm = dvmClass.vm;
        dvmClass.checkJni().callVoidMethod(vm, dvmObject, this, varArg);
    }

    int callStaticIntMethod(VarArg varArg) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callStaticIntMethod(vm, dvmClass, this, varArg);
    }

    int callStaticIntMethodV(VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callStaticIntMethodV(vm, dvmClass, this, vaList);
    }

    long callStaticLongMethodA(VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callStaticLongMethodV(vm, dvmClass, this, vaList);
    }

    long callStaticLongMethod(VarArg varArg) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callStaticLongMethod(vm, dvmClass, this, varArg);
    }

    long callStaticLongMethodV(VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callStaticLongMethodV(vm, dvmClass, this, vaList);
    }

    boolean CallStaticBooleanMethod(VarArg varArg) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callStaticBooleanMethod(vm, dvmClass, this, varArg);
    }

    boolean callStaticBooleanMethodV(VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callStaticBooleanMethodV(vm, dvmClass, this, vaList);
    }

    float callStaticFloatMethod(VarArg varArg) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callStaticFloatMethod(vm, dvmClass, this, varArg);
    }

    double callStaticDoubleMethod(VarArg varArg) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callStaticDoubleMethod(vm, dvmClass, this, varArg);
    }

    void callStaticVoidMethod(VarArg varArg) {
        BaseVM vm = dvmClass.vm;
        dvmClass.checkJni().callStaticVoidMethod(vm, dvmClass, this, varArg);
    }

    void callStaticVoidMethodV(VaList vaList) {
        BaseVM vm = dvmClass.vm;
        dvmClass.checkJni().callStaticVoidMethodV(vm, dvmClass, this, vaList);
    }

    void callStaticVoidMethodA(VaList vaList) {
        BaseVM vm = dvmClass.vm;
        dvmClass.checkJni().callStaticVoidMethodV(vm, dvmClass, this, vaList);
    }

    DvmObject<?> newObjectV(VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().newObjectV(vm, dvmClass, this, vaList);
    }

    DvmObject<?> newObjectA(VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().newObjectV(vm, dvmClass, this, vaList);
    }

    DvmObject<?> newObject(VarArg varArg) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().newObject(vm, dvmClass, this, varArg);
    }

    void callVoidMethodV(DvmObject<?>  dvmObject, VaList vaList) {
        BaseVM vm = dvmClass.vm;
        dvmClass.checkJni().callVoidMethodV(vm, dvmObject, this, vaList);
    }

    void callVoidMethodA(DvmObject<?>  dvmObject, VaList vaList) {
        BaseVM vm = dvmClass.vm;
        dvmClass.checkJni().callVoidMethodV(vm, dvmObject, this, vaList);
    }

    float callFloatMethodV(DvmObject<?>  dvmObject, VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().callFloatMethodV(vm, dvmObject, this, vaList);
    }

    final DvmObject<?>  toReflectedMethod() {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().toReflectedMethod(vm, dvmClass, this);
    }

    private Shorty[] shortyCache;

    public final Shorty[] decodeArgsShorty() {
        if (shortyCache == null) {
            shortyCache = Shorty.parse(args.substring(1, args.indexOf(')')));
        }
        return shortyCache;
    }

    public Member member;

    public void setMember(Member member) {
        ((AccessibleObject) member).setAccessible(true);
        if (!Modifier.isStatic(member.getModifiers()) && isStatic) {
            throw new IllegalStateException(toString());
        }
        if (member.getDeclaringClass().getName().equals(dvmClass.getName())) {
            this.member = member;
        }
    }

    @Override
    public String toString() {
        return getSignature();
    }
}
