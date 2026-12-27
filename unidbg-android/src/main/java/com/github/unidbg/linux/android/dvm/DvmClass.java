package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.pointer.UnidbgPointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeSet;

public class DvmClass extends DvmObject<Class<?>> {

    private static final Logger log = LoggerFactory.getLogger(DvmClass.class);

    private static final String ROOT_CLASS = "java/lang/Class";
    private static final String OBJECT_CLASS = "java/lang/Object";

    public final BaseVM vm;
    private DvmClass superClass;
    private DvmClass[] interfaceClasses;
    private final String className;

    protected DvmClass(BaseVM vm, String className, DvmClass superClass, DvmClass[] interfaceClasses) {
        this(vm, className, superClass, interfaceClasses, null);
    }

    protected DvmClass(BaseVM vm, String className, DvmClass superClass, DvmClass[] interfaceClasses, Class<?> value) {
        super(ROOT_CLASS.equals(className) ? null : vm.resolveClass(ROOT_CLASS), value);
        this.vm = vm;
        this.superClass = superClass;
        this.interfaceClasses = interfaceClasses;
        this.className = className;
    }

    /**
     * Completes a class that was made without them, like one that native code found first.
     */
    final void setSuperClasses(DvmClass superClass, DvmClass[] interfaceClasses) {
        if (this.superClass == null && isNotInstance(superClass)) {
            this.superClass = superClass;
        }
        if (this.interfaceClasses.length == 0 && Arrays.stream(interfaceClasses).allMatch(this::isNotInstance)) {
            this.interfaceClasses = interfaceClasses;
        }
    }

    private boolean isNotInstance(DvmClass superClass) {
        if (superClass.isInstance(this)) {
            log.warn("{} is not made a super class of {}, which is one of its own", superClass, this);
            return false;
        }
        return true;
    }

    @SuppressWarnings("unused")
    public DvmClass getSuperclass() {
        return superClass;
    }

    @SuppressWarnings("unused")
    public DvmClass[] getInterfaces() {
        return interfaceClasses;
    }

    @Override
    public DvmClass getObjectType() {
        if (ROOT_CLASS.equals(className)) {
            return this;
        }

        return super.getObjectType();
    }

    public String getClassName() {
        return className;
    }

    public String getName() {
        return className.replace('/', '.');
    }

    public DvmObject<?> newObject(Object value) {
        return new DvmObject<>(this, value);
    }

    DvmObject<?> allocObject() {
        String signature = this.getClassName() + "->allocObject";
        if (log.isDebugEnabled()) {
            log.debug("allocObject signature={}", signature);
        }
        return checkJni().allocObject(vm, this, signature);
    }

    // The ids of the members, by their signature.
    private final Map<String, Long> staticMethods = new HashMap<>();
    private final Map<String, Long> methods = new HashMap<>();
    private final Map<String, Long> staticFields = new HashMap<>();
    private final Map<String, Long> fields = new HashMap<>();

    long getStaticMethodID(String methodName, String args) {
        String signature = getClassName() + "->" + methodName + args;
        if (!isMethodType(args) || !checkJni().acceptMethod(this, signature, true)) {
            return noSuchMethod("static", methodName, args);
        }
        return getMethodID(staticMethods, signature, methodName, args, true);
    }

    long getMethodID(String methodName, String args) {
        String signature = getClassName() + "->" + methodName + args;
        if (!isMethodType(args) || vm.jni != null && !vm.jni.acceptMethod(this, signature, false)) {
            return noSuchMethod("non-static", methodName, args);
        }
        return getMethodID(methods, signature, methodName, args, false);
    }

    /**
     * Native code asks for methods with types that no method can have too, like {@code Ljava/lang/String;}.
     */
    private static boolean isMethodType(String args) {
        return args.startsWith("(");
    }

    private long noSuchMethod(String kind, String methodName, String args) {
        vm.throwException(vm.resolveClass("java/lang/NoSuchMethodError").newObject("no " + kind + " method \"L" + getClassName() + ";." + methodName + args + "\""));
        return 0;
    }

    private long getMethodID(Map<String, Long> ids, String signature, String methodName, String args, boolean isStatic) {
        Long id = ids.get(signature);
        if (id == null) {
            id = vm.addMethod(new DvmMethod(this, methodName, args, isStatic), findNative(methodName, args));
            ids.put(signature, id);
        }
        if (log.isDebugEnabled()) {
            log.debug("getMethodID signature={}, isStatic={}, id=0x{}", signature, isStatic, Long.toHexString(id));
        }
        return id;
    }

    long getStaticFieldID(String fieldName, String fieldType) {
        return getFieldID(staticFields, fieldName, fieldType, true);
    }

    long getFieldID(String fieldName, String fieldType) {
        return getFieldID(fields, fieldName, fieldType, false);
    }

    private long getFieldID(Map<String, Long> ids, String fieldName, String fieldType, boolean isStatic) {
        String signature = getClassName() + "->" + fieldName + ":" + fieldType;
        if (vm.jni != null && !vm.jni.acceptField(this, signature, isStatic)) {
            vm.throwException(vm.resolveClass("java/lang/NoSuchFieldError").newObject("no \"" + fieldType + "\" field \"" + fieldName + "\" in class \"L" + getClassName() + ";\" or its superclasses"));
            return 0;
        }
        Long id = ids.get(signature);
        if (id == null) {
            id = vm.addField(new DvmField(this, fieldName, fieldType, isStatic));
            ids.put(signature, id);
        }
        if (log.isDebugEnabled()) {
            log.debug("getFieldID signature={}, isStatic={}, id=0x{}", signature, isStatic, Long.toHexString(id));
        }
        return id;
    }

    /**
     * @param methodName {@code <init>} for a constructor.
     * @param args the types of the arguments and of the result, like {@code (Ljava/lang/String;I)V}.
     * @return a java.lang.reflect.Method or Constructor for a {@link Jni} to return, whose method FromReflectedMethod finds.
     */
    @SuppressWarnings("unused")
    public DvmObject<?> newReflectedMethod(String methodName, String args, boolean isStatic) {
        return new DvmMethod(this, methodName, args, isStatic).newReflectedMethod();
    }

    /**
     * @param fieldType like {@code Ljava/lang/String;} or {@code I}.
     * @return a java.lang.reflect.Field for a {@link Jni} to return, whose field FromReflectedField finds.
     */
    @SuppressWarnings("unused")
    public DvmObject<?> newReflectedField(String fieldName, String fieldType, boolean isStatic) {
        return new DvmField(this, fieldName, fieldType, isStatic).newReflectedField();
    }

    @Override
    public String toString() {
        return "class " + getClassName();
    }

    private final Map<String, UnidbgPointer> nativesMap = new HashMap<>();

    /**
     * Binds a native method to a function as RegisterNatives does, to call one that the library neither registers nor
     * exports under its JNI name with callStaticJniMethod.
     *
     * @param args the types, like (Ljava/lang/String;)[B
     */
    public final void registerNative(String methodName, String args, UnidbgPointer fnPtr) {
        nativesMap.put(methodName + args, fnPtr);

        String signature = getClassName() + "->" + methodName + args;
        registerNative(staticMethods, signature, fnPtr);
        registerNative(methods, signature, fnPtr);
    }

    final void unregisterNatives() {
        for (String method : nativesMap.keySet()) {
            String signature = getClassName() + "->" + method;
            unregisterNative(staticMethods.get(signature));
            unregisterNative(methods.get(signature));
        }
        nativesMap.clear();
    }

    private void unregisterNative(Long id) {
        if (id != null) {
            vm.unregisterNative(id);
        }
    }

    private void registerNative(Map<String, Long> ids, String signature, UnidbgPointer fnPtr) {
        Long id = ids.get(signature);
        if (id != null) {
            vm.registerNative(id, fnPtr);
        }
    }

    /**
     * @return the registered or exported native function of a method, null without one.
     */
    private UnidbgPointer findNative(String methodName, String args) {
        Emulator<?> emulator = vm.getEmulator();
        UnidbgPointer fnPtr = nativesMap.get(methodName + args);
        if (fnPtr == null) {
            fnPtr = findExport(emulator, buildJniSymbolName(methodName));
        }
        if (fnPtr == null) {
            fnPtr = findExport(emulator, buildLongJniSymbolName(methodName, args));
        }
        return fnPtr;
    }

    private static UnidbgPointer findExport(Emulator<?> emulator, String symbolName) {
        for (Module module : emulator.getMemory().getLoadedModules()) {
            Symbol symbol = module.findSymbolByName(symbolName, false);
            if (symbol != null) {
                return (UnidbgPointer) symbol.createPointer(emulator);
            }
        }
        return null;
    }

    public final UnidbgPointer findNativeFunction(Emulator<?> emulator, String method) {
        UnidbgPointer fnPtr = nativesMap.get(method);
        int index = method.indexOf('(');
        if (fnPtr == null && index == -1) {
            index = method.length();
        }
        String symbolName = buildJniSymbolName(method.substring(0, index));
        if (fnPtr == null) {
            fnPtr = findExport(emulator, symbolName);
        }
        if (fnPtr == null) {
            String longSymbolName = buildLongJniSymbolName(method.substring(0, index), method.substring(index));
            fnPtr = findExport(emulator, longSymbolName);
            if (fnPtr != null) {
                symbolName = longSymbolName;
            }
        }
        if (fnPtr == null) {
            throw new IllegalArgumentException("find method failed: " + method + ", " + getClassName() + " has registered " + new TreeSet<>(nativesMap.keySet()) + ", and no module exports " + symbolName);
        }
        if (vm.verbose) {
            System.out.printf("Find native function %s => %s%n", symbolName, fnPtr);
        }
        return fnPtr;
    }

    private static void mangleForJni(StringBuilder builder, String name) {
        char[] chars = name.toCharArray();
        for (char c : chars) {
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
                builder.append(c);
            } else if (c == '.' || c == '/') {
                builder.append("_");
            } else if (c == '_') {
                builder.append("_1");
            } else if (c == ';') {
                builder.append("_2");
            } else if (c == '[') {
                builder.append("_3");
            } else {
                builder.append(String.format("_0%04x", c & 0xffff));
            }
        }
    }

    private String buildJniSymbolName(String methodName) {
        StringBuilder builder = new StringBuilder();
        builder.append("Java_");
        mangleForJni(builder, getClassName());
        builder.append("_");
        mangleForJni(builder, methodName);
        return builder.toString();
    }

    private String buildLongJniSymbolName(String methodName, String signature) {
        StringBuilder builder = new StringBuilder(buildJniSymbolName(methodName));
        builder.append("__");
        int end = signature.lastIndexOf(')');
        String args = end > 1 ? signature.substring(1, end) : "";
        mangleForJni(builder, args);
        return builder.toString();
    }

    @Override
    final DvmClass getNativeClass() {
        return this;
    }

    public void callStaticJniMethod(Emulator<?> emulator, String method, Object...args) {
        callNative(emulator, method, args);
    }

    @SuppressWarnings("unused")
    public boolean callStaticJniMethodBoolean(Emulator<?> emulator, String method, Object...args) {
        return BaseVM.valueOf(callStaticJniMethodInt(emulator, method, args));
    }

    @SuppressWarnings("unused")
    public int callStaticJniMethodInt(Emulator<?> emulator, String method, Object...args) {
        return callNative(emulator, method, args).intValue();
    }

    @SuppressWarnings("unused")
    public long callStaticJniMethodLong(Emulator<?> emulator, String method, Object...args) {
        return callNative(emulator, method, args).longValue();
    }

    private Number callNative(Emulator<?> emulator, String method, Object[] args) {
        return vm.localRefs.call(() -> callJniMethod(emulator, vm, this, this, method, args));
    }

    @SuppressWarnings("unused")
    public <T extends DvmObject<?>> T callStaticJniMethodObject(Emulator<?> emulator, String method, Object...args) {
        return vm.localRefs.call(() -> vm.getObject(callJniMethod(emulator, vm, this, this, method, args).intValue()));
    }

    final boolean isInstance(DvmClass dvmClass) {
        if (dvmClass == this || OBJECT_CLASS.equals(dvmClass.className)) {
            return true;
        }

        for (DvmClass dc : interfaceClasses) {
            if (dc.isInstance(dvmClass)) {
                return true;
            }
        }
        if (superClass != null) {
            return superClass.isInstance(dvmClass);
        } else {
            return false;
        }
    }

    private JniFunction jni;

    protected final void setJni(JniFunction jni) {
        this.jni = jni;
    }

    /**
     * @return the jni of this class, without one that of the vm.
     */
    final Jni checkJni() {
        if (jni != null) {
            return jni;
        }
        if (vm.jni == null) {
            throw new IllegalStateException("Please vm.setJni(jni)");
        }
        return vm.jni;
    }

}
