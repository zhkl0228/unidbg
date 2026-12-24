package com.github.unidbg.linux.android.dvm;

import java.lang.reflect.AccessibleObject;
import java.lang.reflect.Member;
import java.lang.reflect.Modifier;
import java.util.UUID;

public class DvmMethod {

    final DvmClass dvmClass;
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

    /**
     * Call the method of the {@link Jni}, which has one for each type a method returns.
     * @param type   the return type of the function of the JNI
     * @param object null for a static method
     * @param args   a {@link VaList} for the functions that end with V or A, which come to the method that ends with V
     * @return the boxed value, null for V
     */
    final Object call(char type, DvmObject<?> object, VarArg args) {
        Jni jni = dvmClass.checkJni();
        if (args instanceof VaList) {
            VaList vaList = (VaList) args;
            return isStatic ? callStaticV(jni, type, vaList) : callV(jni, type, object, vaList);
        } else {
            return isStatic ? callStatic(jni, type, args) : call(jni, type, object, args);
        }
    }

    private Object call(Jni jni, char type, DvmObject<?> object, VarArg varArg) {
        BaseVM vm = dvmClass.vm;
        switch (type) {
            case 'L':
                return jni.callObjectMethod(vm, object, this, varArg);
            case 'Z':
                return jni.callBooleanMethod(vm, object, this, varArg);
            case 'B':
                return jni.callByteMethod(vm, object, this, varArg);
            case 'C':
                return jni.callCharMethod(vm, object, this, varArg);
            case 'S':
                return jni.callShortMethod(vm, object, this, varArg);
            case 'I':
                return jni.callIntMethod(vm, object, this, varArg);
            case 'J':
                return jni.callLongMethod(vm, object, this, varArg);
            case 'F':
                return jni.callFloatMethod(vm, object, this, varArg);
            case 'D':
                return jni.callDoubleMethod(vm, object, this, varArg);
            case 'V':
                jni.callVoidMethod(vm, object, this, varArg);
                return null;
            default:
                throw new IllegalStateException("type=" + type);
        }
    }

    private Object callV(Jni jni, char type, DvmObject<?> object, VaList vaList) {
        BaseVM vm = dvmClass.vm;
        switch (type) {
            case 'L':
                return jni.callObjectMethodV(vm, object, this, vaList);
            case 'Z':
                return jni.callBooleanMethodV(vm, object, this, vaList);
            case 'B':
                return jni.callByteMethodV(vm, object, this, vaList);
            case 'C':
                return jni.callCharMethodV(vm, object, this, vaList);
            case 'S':
                return jni.callShortMethodV(vm, object, this, vaList);
            case 'I':
                return jni.callIntMethodV(vm, object, this, vaList);
            case 'J':
                return jni.callLongMethodV(vm, object, this, vaList);
            case 'F':
                return jni.callFloatMethodV(vm, object, this, vaList);
            case 'D':
                return jni.callDoubleMethodV(vm, object, this, vaList);
            case 'V':
                jni.callVoidMethodV(vm, object, this, vaList);
                return null;
            default:
                throw new IllegalStateException("type=" + type);
        }
    }

    private Object callStatic(Jni jni, char type, VarArg varArg) {
        BaseVM vm = dvmClass.vm;
        switch (type) {
            case 'L':
                return jni.callStaticObjectMethod(vm, dvmClass, this, varArg);
            case 'Z':
                return jni.callStaticBooleanMethod(vm, dvmClass, this, varArg);
            case 'B':
                return jni.callStaticByteMethod(vm, dvmClass, this, varArg);
            case 'C':
                return jni.callStaticCharMethod(vm, dvmClass, this, varArg);
            case 'S':
                return jni.callStaticShortMethod(vm, dvmClass, this, varArg);
            case 'I':
                return jni.callStaticIntMethod(vm, dvmClass, this, varArg);
            case 'J':
                return jni.callStaticLongMethod(vm, dvmClass, this, varArg);
            case 'F':
                return jni.callStaticFloatMethod(vm, dvmClass, this, varArg);
            case 'D':
                return jni.callStaticDoubleMethod(vm, dvmClass, this, varArg);
            case 'V':
                jni.callStaticVoidMethod(vm, dvmClass, this, varArg);
                return null;
            default:
                throw new IllegalStateException("type=" + type);
        }
    }

    private Object callStaticV(Jni jni, char type, VaList vaList) {
        BaseVM vm = dvmClass.vm;
        switch (type) {
            case 'L':
                return jni.callStaticObjectMethodV(vm, dvmClass, this, vaList);
            case 'Z':
                return jni.callStaticBooleanMethodV(vm, dvmClass, this, vaList);
            case 'B':
                return jni.callStaticByteMethodV(vm, dvmClass, this, vaList);
            case 'C':
                return jni.callStaticCharMethodV(vm, dvmClass, this, vaList);
            case 'S':
                return jni.callStaticShortMethodV(vm, dvmClass, this, vaList);
            case 'I':
                return jni.callStaticIntMethodV(vm, dvmClass, this, vaList);
            case 'J':
                return jni.callStaticLongMethodV(vm, dvmClass, this, vaList);
            case 'F':
                return jni.callStaticFloatMethodV(vm, dvmClass, this, vaList);
            case 'D':
                return jni.callStaticDoubleMethodV(vm, dvmClass, this, vaList);
            case 'V':
                jni.callStaticVoidMethodV(vm, dvmClass, this, vaList);
                return null;
            default:
                throw new IllegalStateException("type=" + type);
        }
    }

    DvmObject<?> newObjectV(VaList vaList) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().newObjectV(vm, dvmClass, this, vaList);
    }

    DvmObject<?> newObject(VarArg varArg) {
        BaseVM vm = dvmClass.vm;
        return dvmClass.checkJni().newObject(vm, dvmClass, this, varArg);
    }

    final DvmObject<?> toReflectedMethod() {
        BaseVM vm = dvmClass.vm;
        DvmObject<?> object = dvmClass.checkJni().toReflectedMethod(vm, dvmClass, this);
        return object == null ? newReflectedMethod() : object;
    }

    /**
     * @return a java.lang.reflect.Method or Constructor whose value is this.
     */
    final DvmObject<?> newReflectedMethod() {
        return dvmClass.vm.resolveClass(isConstructor() ? "java/lang/reflect/Constructor" : "java/lang/reflect/Method").newObject(this);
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
