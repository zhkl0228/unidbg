package com.github.unidbg.art;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.pointer.UnidbgPointer;

import java.nio.charset.StandardCharsets;

/**
 * What the runtime has for a method, see runtime/art_method.h and libdexfile/dex/modifiers.h of ART in Android 16.
 */
final class ArtMethod {

    // Where it has what
    private static final int DECLARING_CLASS = 0, ACCESS_FLAGS = 4, NUMBER = 8, DATA = 16, ENTRY_POINT = 24, SIZE = 32;

    private static final int ARRAY_HEADER = 8; // of the methods of a class, with their count

    // Where the objects of the runtime have it, see runtime/mirror
    private static final int CLASS_LOADER = 8, DEX_CACHE = 16; // java.lang.Class
    private static final int LOCATION = 12; // java.lang.DexCache
    private static final int COUNT = 8, VALUE = 16; // java.lang.String

    private static final int JAVA_FLAGS = 0xffff, CONSTRUCTOR = 0x10000, DECLARED_SYNCHRONIZED = 0x20000;
    private static final int PRIVATE = 2, STATIC = 8, NATIVE = 0x100, ABSTRACT = 0x400;
    private static final int DEFAULT = 0x400000, COPIED = 0x1000000, HIDDEN_API = 0x30000000;
    private static final int COMPILE_DO_NOT_BOTHER = 0x2000000;
    private static final int INTRINSIC = 0x80000000; // its number is in the bits that mean something else otherwise

    private final AndroidEmulator emulator;
    private final ArtRuntime runtime;
    private final UnidbgPointer method;

    ArtMethod(AndroidEmulator emulator, ArtRuntime runtime, UnidbgPointer method) {
        this.emulator = emulator;
        this.runtime = runtime;
        this.method = method;
    }

    long getAddress() {
        return method.peer;
    }

    /**
     * @param methods where the runtime has those of a class
     */
    static long getAddress(long methods, int index) {
        return methods + ARRAY_HEADER + index * (long) SIZE;
    }

    boolean isInitializer() {
        return (method.getInt(ACCESS_FLAGS) & (CONSTRUCTOR | STATIC)) == (CONSTRUCTOR | STATIC);
    }

    boolean isAbstract() {
        return (method.getInt(ACCESS_FLAGS) & ABSTRACT) != 0;
    }

    /**
     * @return another one that runs the code which this one has now, for good: stack traces and calls that run have it
     */
    ArtMethod copy() {
        UnidbgPointer copy = runtime.copyMethod(method);
        UnidbgPointer entryPoint = method.getPointer(ENTRY_POINT);
        if (runtime.contains(entryPoint)) { // the fast interpreter, where the copy has the slow one
            copy.setPointer(ENTRY_POINT, entryPoint);
        }
        return new ArtMethod(emulator, runtime, copy);
    }

    /**
     * Lets a call by reflection run this very method, and not that of the object which overrides it.
     */
    void makeDirect() {
        int flags = method.getInt(ACCESS_FLAGS);
        if ((flags & STATIC) == 0) {
            method.setInt(ACCESS_FLAGS, flags | PRIVATE);
        }
    }

    private UnidbgPointer getObject(UnidbgPointer owner, int field) {
        return UnidbgPointer.pointer(emulator, owner.getInt(field) & 0xffffffffL);
    }

    /**
     * Makes this a native method. The garbage collector must not run.
     *
     * @param function as JNI has it
     */
    void setFunction(CompiledCode compiledCode, UnidbgPointer function) {
        int flags = method.getInt(ACCESS_FLAGS);
        UnidbgPointer type = getObject(method, DECLARING_CLASS);
        if ((flags & NATIVE) == 0 && type.getInt(CLASS_LOADER) == 0) { // or it is in no other one
            UnidbgPointer location = getObject(getObject(type, DEX_CACHE), LOCATION);
            compiledCode.separate(new String(location.getByteArray(VALUE, location.getInt(COUNT) >> 1), StandardCharsets.UTF_8), method.getInt(NUMBER));
        }
        int kept = JAVA_FLAGS | CONSTRUCTOR | DECLARED_SYNCHRONIZED | ((flags & INTRINSIC) == 0 ? DEFAULT | COPIED | HIDDEN_API : 0);
        method.setInt(ACCESS_FLAGS, flags & kept | NATIVE | COMPILE_DO_NOT_BOTHER);
        method.setPointer(DATA, function);
        method.setLong(ENTRY_POINT, compiledCode.getNativeStub());
    }

    boolean hasCode() {
        return (method.getInt(ACCESS_FLAGS) & (NATIVE | ABSTRACT)) == 0;
    }

    /**
     * Has the interpreter run this from now on, which must have code.
     */
    void interpret(CompiledCode compiledCode) {
        long code = runtime.getSystemCode(method);
        if (code != 0) {
            compiledCode.interpret(code); // which the method gets again when its class is initialized
        }
        method.setInt(ACCESS_FLAGS, method.getInt(ACCESS_FLAGS) | COMPILE_DO_NOT_BOTHER);
        method.setLong(ENTRY_POINT, compiledCode.getInterpreter());
    }

    /**
     * Lets the first call do nothing, for a method without a result.
     */
    void skipFirstCall() {
        UnidbgPointer code = method.getPointer(ENTRY_POINT);
        method.setPointer(ENTRY_POINT, emulator.getSvcMemory().registerSvc(new Arm64Svc("skipFirstCall") {
            @Override
            public long handle(Emulator<?> emulator) {
                method.setPointer(ENTRY_POINT, code);
                return 0;
            }
        }));
    }

}
