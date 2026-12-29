package com.github.unidbg.art;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.CallResult;
import com.github.unidbg.GuestCall;
import com.github.unidbg.Module;
import com.github.unidbg.linux.AndroidElfLoader;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.pointer.UnidbgPointer;

import java.lang.ref.PhantomReference;
import java.lang.ref.Reference;
import java.lang.ref.ReferenceQueue;
import java.lang.reflect.Array;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * The virtual machine of Android in the guest: starts it, calls it, and turns the values of Java of one side into those of the other.
 */
final class ArtRuntime {

    private static final String LIBRARY = "/apex/com.android.art/lib64/libart.so";
    private static final String BOOT_IMAGE = "/system/framework/boot.art:/system/framework/boot-framework-adservices.art"; // with the classes of the system as they are once initialized
    private static final int JNI_VERSION_1_6 = 0x10006;
    private static final int POINTER_SIZE = 8;

    private final AndroidEmulator emulator;
    private final Module library;
    private JniEnv env; // of the thread that runs

    /**
     * @param classPath the APKs, JARs or DEX files with the classes of the app
     * @param libraries the directory with the libraries of the app
     * @param targetSdk the version of Android that the app is made for
     */
    ArtRuntime(AndroidEmulator emulator, SystemResolver system, String classPath, String libraries, int targetSdk) {
        this.emulator = emulator;
        this.library = system.loadRuntime(emulator.getMemory(), LIBRARY);

        String bootClassPath = system.getBootClassPath();
        setEnvironment("ANDROID_ART_ROOT", "/apex/com.android.art");
        setEnvironment("ANDROID_I18N_ROOT", "/apex/com.android.i18n");
        setEnvironment("ANDROID_TZDATA_ROOT", "/apex/com.android.tzdata");
        setEnvironment("BOOTCLASSPATH", bootClassPath);

        this.env = createVirtualMachine("-Xbootclasspath:" + bootClassPath, "-Ximage:" + BOOT_IMAGE, "-Djava.class.path=" + classPath, "-Djava.library.path=" + libraries,
                "-Xusejit:false"); // it needs two mappings of one memfd that have the same memory at once
        ArtObject runtime = findClass("dalvik/system/VMRuntime").callStatic("getRuntime()Ldalvik/system/VMRuntime;");
        runtime.call("setTargetSdkVersion(I)V", targetSdk);
    }

    private void setEnvironment(String name, String value) {
        call(library, "setenv", name, value, 1);
    }

    /**
     * @param library that has the function, or needs one that has it
     */
    private CallResult call(Module library, String function, Object... args) {
        return GuestCall.call(emulator, function, library.findSymbolByName(function).getAddress(), args);
    }

    private JniEnv createVirtualMachine(String... options) {
        List<MemoryBlock> blocks = new ArrayList<>();
        try {
            UnidbgPointer array = allocate(options.length * 2 * POINTER_SIZE, blocks); // JavaVMOption
            for (int i = 0; i < options.length; i++) {
                UnidbgPointer option = allocate(options[i].length() + 1, blocks);
                option.setString(0, options[i]);
                array.setPointer((long) i * 2 * POINTER_SIZE, option);
                array.setPointer((long) i * 2 * POINTER_SIZE + POINTER_SIZE, null);
            }
            UnidbgPointer args = allocate(3 * POINTER_SIZE, blocks); // JavaVMInitArgs
            args.setInt(0, JNI_VERSION_1_6);
            args.setInt(4, options.length);
            args.setPointer(8, array);
            args.setLong(16, 0); // ignoreUnrecognized
            UnidbgPointer result = allocate(2 * POINTER_SIZE, blocks);
            int error = call(library, "JNI_CreateJavaVM", result, result.share(POINTER_SIZE), args).intValue();
            if (error != 0) {
                throw new IllegalStateException("The runtime does not start: " + error + ", its log tells why");
            }
            UnidbgPointer jniEnv = result.getPointer(POINTER_SIZE);
            Module framework = emulator.getMemory().findModule("libandroid_runtime.so"); // one of the libraries that a start loads for all apps needs it
            if (call(framework, "registerFrameworkNatives", jniEnv).intValue() != 0) {
                throw new IllegalStateException("The native methods of the system are not registered, the log tells why");
            }
            return new JniEnv(emulator, jniEnv);
        } finally {
            blocks.forEach(MemoryBlock::free);
        }
    }

    private UnidbgPointer allocate(int size, List<MemoryBlock> blocks) {
        MemoryBlock block = emulator.getMemory().malloc(size, true);
        blocks.add(block);
        return block.getPointer();
    }

    Module getLibrary() {
        return library;
    }

    /**
     * @param name without lib and .so
     */
    Module loadLibrary(String name) {
        ArtObject classLoader = findClass("java/lang/ClassLoader").callStatic("getSystemClassLoader()Ljava/lang/ClassLoader;");
        ArtObject runtime = findClass("java/lang/Runtime").callStatic("getRuntime()Ljava/lang/Runtime;");
        runtime.call("loadLibrary0(Ljava/lang/ClassLoader;Ljava/lang/Class;Ljava/lang/String;)V", classLoader, null, name);
        String path = classLoader.call("findLibrary(Ljava/lang/String;)Ljava/lang/String;", name);
        return ((AndroidElfLoader) emulator.getMemory()).getDynamicLinker().findModule(path);
    }

    /**
     * Holds the global reference of an object until nobody uses that any more.
     */
    private static final class ObjectReference extends PhantomReference<ArtObject> {
        private final long reference;

        ObjectReference(ArtObject object, ReferenceQueue<ArtObject> queue) {
            super(object, queue);
            this.reference = object.reference;
        }
    }

    private final ReferenceQueue<ArtObject> unused = new ReferenceQueue<>();
    private final Set<ObjectReference> references = new HashSet<>();

    /**
     * Runs calls of JNI, whose local references are gone afterwards.
     */
    private <V> V run(Supplier<V> calls) {
        for (Reference<? extends ArtObject> object; (object = unused.poll()) != null; ) {
            references.remove((ObjectReference) object);
            env.deleteGlobalRef(((ObjectReference) object).reference);
        }
        env.pushLocalFrame();
        try {
            return calls.get();
        } finally {
            env.popLocalFrame();
        }
    }

    private <V extends ArtObject> V keep(V object) {
        references.add(new ObjectReference(object, unused));
        return object;
    }

    private void checkException(String code) {
        long throwable = env.takeException();
        if (throwable != 0) {
            throw new ArtException(code, getStackTrace(throwable), (ArtObject) toHost(throwable), getHostCause(throwable));
        }
    }

    // What code of the host threw last, and the object of the guest for it
    private Throwable failure;
    private ArtObject guestFailure;

    private Throwable getHostCause(long throwable) {
        if (failure == null) {
            return null;
        }
        long getCause = env.getMethodId(env.findClass("java/lang/Throwable"), false, "getCause", "()Ljava/lang/Throwable;");
        for (long cause = throwable; cause != 0; cause = env.callMethod(cause, false, getCause, 'L', new long[0]).longValue()) {
            if (env.isSameObject(cause, guestFailure.reference)) {
                return failure;
            }
        }
        return null;
    }

    private void throwInGuest(Throwable thrown) {
        if (thrown instanceof ArtException) {
            env.throwObject(((ArtException) thrown).getThrowable().reference);
            return;
        }
        env.throwNew(env.findClass("java/lang/RuntimeException"), thrown.toString());
        long throwable = env.takeException();
        failure = thrown;
        guestFailure = (ArtObject) toHost(throwable);
        env.throwObject(throwable);
    }

    private String getStackTrace(long throwable) {
        long writer = env.findClass("java/io/StringWriter"), printer = env.findClass("java/io/PrintWriter");
        long text = env.newObject(writer, env.getMethodId(writer, false, "<init>", "()V"), new long[0]);
        long stream = env.newObject(printer, env.getMethodId(printer, false, "<init>", "(Ljava/io/Writer;)V"), new long[]{text});
        long print = env.getMethodId(env.findClass("java/lang/Throwable"), false, "printStackTrace", "(Ljava/io/PrintWriter;)V");
        env.callMethod(throwable, false, print, 'V', new long[]{stream});
        long toString = env.getMethodId(writer, false, "toString", "()Ljava/lang/String;");
        return env.getString(env.callMethod(text, false, toString, 'L', new long[0]).longValue());
    }

    private final Map<String, ArtClass> classes = new HashMap<>();

    /**
     * @param name with slashes or dots
     */
    ArtClass findClass(String name) {
        ArtClass found = classes.get(name.replace('/', '.'));
        return found != null ? found : run(() -> {
            long clazz = env.findClass(name.replace('.', '/'));
            checkException("Finding the class " + name);
            return toClass(clazz);
        });
    }

    /**
     * Class loaders can have different classes of the same name.
     */
    private ArtClass toClass(long clazz) {
        String name = getClassName(clazz);
        ArtClass known = classes.get(name);
        if (known != null && env.isSameObject(known.reference, clazz)) {
            return known;
        }
        ArtClass found = keep(new ArtClass(this, env.newGlobalRef(clazz), name));
        classes.putIfAbsent(name, found);
        return found;
    }

    private long getName; // Class.getName()

    private String getClassName(long clazz) {
        if (getName == 0) {
            getName = env.getMethodId(env.findClass("java/lang/Class"), false, "getName", "()Ljava/lang/String;");
        }
        return env.getString(env.callMethod(clazz, false, getName, 'L', new long[0]).longValue());
    }

    private long getMethodId(ArtClass type, boolean isStatic, Signature method) {
        return type.getId(isStatic, method.toString(), member -> {
            long id = env.getMethodId(type.reference, isStatic, method.name, method.types);
            checkException("Finding the method " + type.getName() + "->" + member);
            return id;
        });
    }

    /**
     * @param call   gets the arguments and returns the result
     * @param toHost turns the result into what the host has for it, not called when something was thrown
     */
    private <R, V> V call(ArtClass type, Signature signature, Object[] args, Function<long[], R> call, Function<R, V> toHost) {
        List<String> parameters = signature.getParameters(args);
        return run(() -> {
            long[] values = toGuest(parameters, args);
            R result = call.apply(values);
            checkException(type.getName() + "->" + signature);
            readArrays(args, values);
            return toHost.apply(result);
        });
    }

    Object callMethod(ArtObject target, ArtClass type, boolean isStatic, String method, Object[] args) {
        Signature signature = new Signature(method);
        return call(type, signature, args,
                values -> env.callMethod(target.reference, isStatic, getMethodId(type, isStatic, signature), signature.getResultType(), values),
                result -> toHost(signature.result, result));
    }

    ArtObject newObject(ArtClass type, String constructor, Object[] args) {
        Signature signature = new Signature("<init>" + constructor);
        return call(type, signature, args,
                values -> env.newObject(type.reference, getMethodId(type, false, signature), values),
                object -> keep(new ArtObject(this, env.newGlobalRef(object), type)));
    }

    Object callOriginal(ArtObject target, ArtClass type, boolean isStatic, long method, Signature signature, Object[] args) {
        char resultType = signature.getResultType();
        return call(type, signature, args,
                values -> isStatic ? env.callMethod(type.reference, true, method, resultType, values) : env.callNonvirtualMethod(target.reference, type.reference, method, resultType, values),
                result -> toHost(signature.result, result));
    }

    void replaceMethod(ArtClass type, String method, Function<ArtCall, Object> code) {
        Signature signature = new Signature(method);
        run(() -> {
            long id = env.getMethodId(type.reference, true, signature.name, signature.types);
            boolean isStatic = env.takeException() == 0;
            if (!isStatic) {
                id = getMethodId(type, false, signature);
            }
            ArtClass resultType = Primitives.isPrimitive(signature.result) ? null : getResultType(type, id, isStatic);
            new ReplacedMethod(this, emulator, type, signature, isStatic, UnidbgPointer.pointer(emulator, id), resultType, code);
            return null;
        });
    }

    private ArtClass getResultType(ArtClass type, long method, boolean isStatic) {
        long reflected = env.toReflectedMethod(type.reference, method, isStatic);
        long getReturnType = env.getMethodId(env.findClass("java/lang/reflect/Method"), false, "getReturnType", "()Ljava/lang/Class;");
        return toClass(env.callMethod(reflected, false, getReturnType, 'L', new long[0]).longValue());
    }

    /**
     * Runs code of the host for a method that a thread of the guest calls. Its local references are gone when the method returns.
     */
    long runInThread(UnidbgPointer jniEnv, Supplier<Long> code) {
        JniEnv caller = env;
        env = new JniEnv(emulator, jniEnv);
        try {
            return code.get();
        } catch (RuntimeException | Error e) {
            throwInGuest(e);
            return 0;
        } finally {
            env = caller;
        }
    }

    Object[] toHost(List<String> types, long[] values) {
        Object[] args = new Object[values.length];
        for (int i = 0; i < values.length; i++) {
            String type = types.get(i);
            args[i] = Primitives.isPrimitive(type) ? Primitives.fromBits(type.charAt(0), values[i]) : toHost(values[i]);
        }
        return args;
    }

    ArtObject toHostTarget(long target, boolean isStatic) {
        return isStatic ? toClass(target) : keep(new ArtObject(this, env.newGlobalRef(target), toClass(env.getObjectClass(target))));
    }

    void writeArrays(Object[] args, long[] values) {
        for (int i = 0; i < args.length; i++) {
            char primitive = args[i] == null ? 0 : Primitives.getArrayType(args[i]);
            if (primitive != 0) {
                env.setArrayRegion(values[i], primitive, Array.getLength(args[i]), Primitives.getElements(args[i]));
            }
        }
    }

    /**
     * @param type of the result, null for a primitive one
     */
    long toGuestResult(String signature, ArtClass type, Object result) {
        if (type == null) {
            return signature.equals("V") ? 0 : Primitives.toBits(signature.charAt(0), result);
        }
        long object = toGuest(signature, result);
        if (!env.isInstanceOf(object, type.reference)) {
            throw new ClassCastException("The result has to be a " + type.getName() + ": " + result);
        }
        return object;
    }

    private long getFieldId(ArtClass type, boolean isStatic, String field) {
        int separator = field.indexOf(':');
        if (separator == -1) {
            throw new IllegalArgumentException("The type is missing, as in " + field + ":Ljava/lang/String;");
        }
        return type.getId(isStatic, field, member -> {
            long id = env.getFieldId(type.reference, isStatic, field.substring(0, separator), getFieldType(field));
            checkException("Finding the field " + type.getName() + "->" + member);
            return id;
        });
    }

    private static String getFieldType(String field) {
        return field.substring(field.indexOf(':') + 1);
    }

    Object getField(ArtObject target, ArtClass type, boolean isStatic, String field) {
        return run(() -> {
            long id = getFieldId(type, isStatic, field);
            return toHost(getFieldType(field), env.getField(target.reference, isStatic, id, getFieldType(field).charAt(0)));
        });
    }

    void setField(ArtObject target, ArtClass type, boolean isStatic, String field, Object value) {
        run(() -> {
            long id = getFieldId(type, isStatic, field);
            String fieldType = getFieldType(field);
            env.setField(target.reference, isStatic, id, fieldType.charAt(0), Primitives.isPrimitive(fieldType) ? Primitives.toType(fieldType.charAt(0), value) : toGuest(fieldType, value));
            return null;
        });
    }

    private long[] toGuest(List<String> types, Object[] args) {
        long[] values = new long[args.length];
        for (int i = 0; i < args.length; i++) {
            String type = types.get(i);
            values[i] = Primitives.isPrimitive(type) ? Primitives.toBits(type.charAt(0), args[i]) : toGuest(type, args[i]);
        }
        return values;
    }

    /**
     * @param type that is declared, which only an array of objects needs
     * @return a local reference, or that of an object that the guest has already
     */
    private long toGuest(String type, Object value) {
        if (value == null) {
            return 0;
        }
        if (value instanceof ArtObject) {
            return ((ArtObject) value).reference;
        }
        if (value instanceof String) {
            return env.newString((String) value);
        }
        if (value instanceof Object[]) {
            return toGuestArray(type, (Object[]) value);
        }
        char primitive = Primitives.getArrayType(value);
        if (primitive != 0) {
            byte[] elements = Primitives.getElements(value);
            int length = Array.getLength(value);
            long array = env.newPrimitiveArray(primitive, length);
            env.setArrayRegion(array, primitive, length, elements);
            return array;
        }
        return box(value);
    }

    private long toGuestArray(String type, Object[] elements) {
        String elementType = type.charAt(0) == '[' ? type.substring(1) : elements instanceof String[] ? "Ljava/lang/String;" : "Ljava/lang/Object;";
        long elementClass = env.findClass(elementType.charAt(0) == 'L' ? elementType.substring(1, elementType.length() - 1) : elementType);
        checkException("Finding the class of the elements of " + type);
        long array = env.newObjectArray(elements.length, elementClass);
        for (int i = 0; i < elements.length; i++) {
            env.setObjectArrayElement(array, i, toGuest(elementType, elements[i]));
        }
        checkException("Filling an array of " + elementType);
        return array;
    }

    private long box(Object value) {
        char primitive = Primitives.getType(value.getClass());
        String name = value.getClass().getName();
        long clazz = env.findClass(name.replace('.', '/'));
        long valueOf = env.getMethodId(clazz, true, "valueOf", "(" + primitive + ")L" + name.replace('.', '/') + ";");
        return env.callMethod(clazz, true, valueOf, 'L', new long[]{Primitives.toBits(primitive, value)}).longValue();
    }

    /**
     * The arrays of the arguments get what the method has stored to them.
     */
    private void readArrays(Object[] args, long[] values) {
        for (int i = 0; i < args.length; i++) {
            char primitive = args[i] == null ? 0 : Primitives.getArrayType(args[i]);
            if (primitive != 0) {
                byte[] elements = Primitives.getElements(args[i]);
                env.getArrayRegion(values[i], primitive, Array.getLength(args[i]), elements);
                Primitives.setElements(args[i], elements);
            }
        }
    }

    private Object toHost(String type, CallResult result) {
        return Primitives.isPrimitive(type) ? Primitives.toHost(type.charAt(0), result) : toHost(result.longValue());
    }

    private Object toHost(long object) {
        if (object == 0) {
            return null;
        }
        ArtClass type = toClass(env.getObjectClass(object));
        String name = type.getName();
        switch (name) {
            case "java.lang.String":
                return env.getString(object);
            case "java.lang.Class":
                return toClass(object);
        }
        if (name.charAt(0) == '[') {
            return toHostArray(name, object);
        }
        Class<?> box = Primitives.getBox(name);
        if (box != null) {
            char primitive = Primitives.getType(box);
            long value = env.getFieldId(type.reference, false, "value", String.valueOf(primitive));
            return Primitives.toHost(primitive, env.getField(object, false, value, primitive));
        }
        return keep(new ArtObject(this, env.newGlobalRef(object), type));
    }

    /**
     * @param name of the class: that of the elements follows the bracket
     */
    private Object toHostArray(String name, long array) {
        int length = env.getArrayLength(array);
        if (name.length() == 2) {
            char primitive = name.charAt(1);
            Object values = Primitives.newArray(primitive, length);
            byte[] elements = Primitives.getElements(values);
            env.getArrayRegion(array, primitive, length, elements);
            Primitives.setElements(values, elements);
            return values;
        }
        Object[] elements = name.equals("[Ljava.lang.String;") ? new String[length] : new Object[length];
        for (int i = 0; i < length; i++) {
            elements[i] = toHost(env.getObjectArrayElement(array, i));
        }
        return elements;
    }

}
