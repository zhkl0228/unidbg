package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.file.linux.LinuxFileSystem;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.linux.android.ElfLibraryFile;
import com.github.unidbg.linux.android.ElfLibraryRawFile;
import com.github.unidbg.linux.android.dvm.api.DirectByteBuffer;
import com.github.unidbg.linux.android.dvm.apk.Apk;
import com.github.unidbg.linux.android.dvm.apk.ApkFactory;
import com.github.unidbg.linux.android.dvm.apk.AssetResolver;
import com.github.unidbg.linux.android.dvm.array.PrimitiveArray;
import com.github.unidbg.linux.android.dvm.jni.ProxyDvmObject;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.LibraryFile;
import com.sun.jna.Pointer;
import net.dongliu.apk.parser.bean.CertificateMeta;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryMXBean;
import java.lang.management.MemoryUsage;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;

public abstract class BaseVM implements VM, DvmClassFactory {

    private static final Logger log = LoggerFactory.getLogger(BaseVM.class);

    public static boolean valueOf(int value) {
        if (value == VM.JNI_TRUE) {
            return true;
        } else if (value == VM.JNI_FALSE) {
            return false;
        } else {
            throw new IllegalStateException("Invalid boolean value=" + value);
        }
    }

    // Bound retained signature strings per VM rather than growing a global cache.
    // Charge conservatively for UTF-16 content, object/array headers and padding.
    private final AtomicInteger signatureCacheBudget = new AtomicInteger(32 * 1024);

    final boolean reserveSignatureCache(String signature) {
        long cost = 96L + 2L * signature.length();
        int available = signatureCacheBudget.get();
        while (cost <= available) {
            if (signatureCacheBudget.compareAndSet(available, available - (int) cost)) {
                return true;
            }
            available = signatureCacheBudget.get();
        }
        return false;
    }

    private final Map<String, DvmClass> classMap = new HashMap<>();
    private final Map<Integer, DvmClass> classRefMap = new HashMap<>();

    Jni jni;


    boolean verbose, verboseMethodOperation, verboseFieldOperation;

    @Override
    public void setVerbose(boolean verbose) {
        this.verbose = verbose;
    }

    @Override
    public void setVerboseMethodOperation(boolean verboseMethodOperation) {
        this.verboseMethodOperation = verboseMethodOperation;
    }

    @Override
    public void setVerboseFieldOperation(boolean verboseFieldOperation) {
        this.verboseFieldOperation = verboseFieldOperation;
    }

    @Override
    public void throwException(DvmObject<?> throwable) {
        localRefs.setThrowable(throwable);
    }

    final DvmObject<?> getThrowable() {
        return localRefs.getThrowable();
    }

    @Override
    public final void setJni(Jni jni) {
        this.jni = jni;
    }

    private final AndroidEmulator emulator;
    private final Apk apk;
    final InstalledApp installedApp;
    final RunningApp runningApp = new RunningApp(this);

    final Set<String> notFoundClassSet = new HashSet<>();

    @Override
    public void addNotFoundClass(String className) {
        notFoundClassSet.add(className);
    }

    BaseVM(AndroidEmulator emulator, File apkFile) {
        this.emulator = emulator;
        this.localRefs = new LocalRefs(emulator, globalObjectMap);
        this.monitors = new Monitors(emulator);
        this.apk = apkFile == null ? null : ApkFactory.createApk(apkFile);
        this.installedApp = new InstalledApp(this, emulator.is64Bit());
        if (apk != null) {
            emulator.getSyscallHandler().addIOResolver(installedApp);
            if (!emulator.is64Bit()) { // the system makes this link for 32-bit libraries only
                ((LinuxFileSystem) emulator.getFileSystem()).addOtherName("/data/data/" + getPackageName() + "/lib", installedApp.getLibraryDirectory());
            }
        }
    }

    private RuntimeMembers members;

    /**
     * Created with the first id, when the library resolver that decides the runtime is set.
     */
    final RuntimeMembers getMembers() {
        if (members == null) {
            members = RuntimeMembers.create(emulator);
        }
        return members;
    }

    private final Map<Long, DvmMethod> methods = new HashMap<>();
    private final Map<Long, DvmField> fields = new HashMap<>();

    final long addMethod(DvmMethod method, UnidbgPointer fnPtr) {
        long id = getMembers().addMethod(method, fnPtr);
        methods.put(id, method);
        return id;
    }

    final long addField(DvmField field) {
        long id = getMembers().addField(field);
        fields.put(id, field);
        return id;
    }

    final void registerNative(long id, UnidbgPointer fnPtr) {
        getMembers().registerNative(id, methods.get(id), fnPtr);
    }

    /**
     * The method stays a native one, whose function the runtime looks up again with the next call.
     */
    final void unregisterNative(long id) {
        registerNative(id, UnidbgPointer.pointer(emulator, getMembers().missing("the lookup of the native function")));
    }

    /**
     * @return the method to call on an object. As on a device the id alone tells it: the class of the object may not be
     * known to have it.
     */
    final DvmMethod getMethod(UnidbgPointer ref, DvmObject<?> object, UnidbgPointer id) {
        return getMethod(ref, object, object == null ? null : getObjectType(object), id, false);
    }

    final DvmMethod getConstructor(UnidbgPointer clazz, DvmClass dvmClass, UnidbgPointer id) {
        return getMethod(clazz, dvmClass, dvmClass, id, false);
    }

    final DvmMethod getStaticMethod(UnidbgPointer clazz, DvmClass dvmClass, UnidbgPointer id) {
        return getMethod(clazz, dvmClass, dvmClass, id, true);
    }

    private DvmMethod getMethod(UnidbgPointer ref, DvmObject<?> object, DvmClass type, UnidbgPointer id, boolean isStatic) {
        DvmMethod method = methods.get(UnidbgPointer.nativeValue(id));
        if (method == null || method.isStatic != isStatic) {
            throw new BackendException("jmethodID=" + id + " is " + (method == null ? "not known" : method.getSignature()) +
                    ", not from " + (isStatic ? "GetStaticMethodID" : "GetMethodID") + ", object=" + object + ", ref=" + ref);
        }
        checkObject(ref, object, type, method.dvmClass, method.getSignature());
        return method;
    }

    final DvmMethod getReflectedMethod(UnidbgPointer id) {
        DvmMethod method = methods.get(UnidbgPointer.nativeValue(id));
        if (method == null) {
            throw new BackendException("jmethodID=" + id + " is not known");
        }
        return method;
    }

    final DvmField getReflectedField(UnidbgPointer id) {
        DvmField field = fields.get(UnidbgPointer.nativeValue(id));
        if (field == null) {
            throw new BackendException("jfieldID=" + id + " is not known");
        }
        return field;
    }

    final DvmField getField(UnidbgPointer ref, DvmObject<?> object, UnidbgPointer id) {
        return getField(ref, object, object == null ? null : getObjectType(object), id, false);
    }

    final DvmField getStaticField(UnidbgPointer clazz, DvmClass dvmClass, UnidbgPointer id) {
        return getField(clazz, dvmClass, dvmClass, id, true);
    }

    private DvmField getField(UnidbgPointer ref, DvmObject<?> object, DvmClass type, UnidbgPointer id, boolean isStatic) {
        DvmField field = fields.get(UnidbgPointer.nativeValue(id));
        if (field == null || field.isStatic != isStatic) {
            throw new BackendException("jfieldID=" + id + " is " + (field == null ? "not known" : field.getSignature()) +
                    ", not from " + (isStatic ? "GetStaticFieldID" : "GetFieldID") + ", object=" + object + ", ref=" + ref);
        }
        checkObject(ref, object, type, field.dvmClass, field.getSignature());
        return field;
    }

    private final Set<String> warnedMembers = new HashSet<>();

    /**
     * Warns once when the class of the object is not known to have the member: a class has the super classes that
     * resolveClass was given, or the object is not the one it should be.
     */
    private void checkObject(UnidbgPointer ref, DvmObject<?> object, DvmClass type, DvmClass memberClass, String signature) {
        if (object == null) {
            throw new BackendException(signature + " on " + describeMissingObject(ref));
        }
        if (type.isInstance(memberClass) || !warnedMembers.add(type + signature)) {
            return;
        }
        if (object instanceof DvmClass && object != type) {
            log.warn("{} on {}, which is the class itself: for an object of it return resolveClass(\"{}\").newObject(value)",
                    signature, object, ((DvmClass) object).getClassName());
        } else {
            log.warn("{} on {}, whose class is not known to be a {}: if it is one, resolveClass(\"{}\", resolveClass(\"{}\")) tells so",
                    signature, object, memberClass.getName(), type.getClassName(), memberClass.getClassName());
        }
    }

    /**
     * @return the class of an object. An array of objects that was made without one is an Object[].
     */
    final DvmClass getObjectType(DvmObject<?> object) {
        DvmClass type = object.getObjectType();
        return type == null ? resolveClass("[Ljava/lang/Object;") : type;
    }

    private static String describeMissingObject(UnidbgPointer ref) {
        return ref == null ? "null" : "a reference that was deleted or was local to a native method that returned: " + ref;
    }

    /**
     * @return the object of a jobject that must not be null.
     */
    final DvmObject<?> requireObject(UnidbgPointer ref) {
        DvmObject<?> object = getObject(ref);
        if (object == null) {
            throw new BackendException("The object is " + describeMissingObject(ref));
        }
        return object;
    }

    final DvmClass requireDvmClass(UnidbgPointer clazz) {
        DvmClass dvmClass = getDvmClass(clazz);
        if (dvmClass == null) {
            throw new BackendException("The class is " + (clazz == null || getObject(clazz) == null ? describeMissingObject(clazz) : "the object " + getObject(clazz)));
        }
        return dvmClass;
    }

    /**
     * @return the object of the Java runtime an address stands for that native code read from a method or a field, null
     * when it is none.
     */
    public final String describeMissing(long address) {
        return members == null ? null : members.describeMissing(address);
    }

    final static class ObjRef {
        final DvmObject<?> obj;
        final boolean weak;
        ObjRef(DvmObject<?> obj, boolean weak) {
            this.obj = obj;
            this.weak = weak;
            this.refCount = 1;
        }
        int refCount;
        @Override
        public String toString() {
            return String.valueOf(obj);
        }
    }

    final Map<Integer, ObjRef> globalObjectMap = new HashMap<>();
    final Map<Integer, ObjRef> weakGlobalObjectMap = new HashMap<>();
    final LocalRefs localRefs;
    private final Monitors monitors;
    final ReleasedCopies releasedCopies = new ReleasedCopies();

    private DvmClassFactory dvmClassFactory;

    @Override
    public void setDvmClassFactory(DvmClassFactory factory) {
        this.dvmClassFactory = factory;
    }

    @Override
    public final DvmClass resolveClass(String className, DvmClass... interfaceClasses) {
        className = className.replace('.', '/');
        DvmClass dvmClass = classMap.get(className);
        DvmClass superClass = null;
        if (interfaceClasses != null && interfaceClasses.length > 0) {
            superClass = interfaceClasses[0];
            interfaceClasses = Arrays.copyOfRange(interfaceClasses, 1, interfaceClasses.length);
        }
        if (dvmClass == null) {
            if (dvmClassFactory != null) {
                dvmClass = dvmClassFactory.createClass(this, className, superClass, interfaceClasses);
            }
            if (dvmClass == null) {
                dvmClass = this.createClass(this, className, superClass, interfaceClasses);
            }
            classMap.put(className, dvmClass);
        } else if (superClass != null) {
            dvmClass.setSuperClasses(superClass, interfaceClasses);
        }
        addGlobalObject(dvmClass);
        classRefMap.put(dvmClass.getRefEntry(), dvmClass);
        return dvmClass;
    }

    @Override
    public DvmClass createClass(BaseVM vm, String className, DvmClass superClass, DvmClass[] interfaceClasses) {
        return new DvmClass(vm, className, superClass, interfaceClasses);
    }

    /**
     * @return the reference to the object, of the kind asked for.
     */
    final int addObject(DvmObject<?> object, boolean global, boolean weak) {
        while (isEntryOfAnother(object)) { // the entry numbers started over
            object.renewRefEntry();
        }
        int entry = object.getRefEntry();
        int ref = entry | (weak ? IndirectRef.WEAK_GLOBAL : global ? IndirectRef.GLOBAL : IndirectRef.LOCAL);
        if (log.isDebugEnabled()) {
            log.debug("addObject ref=0x{}, global={}", Integer.toHexString(ref), global);
        }
        Object value = object.getValue();
        if (value instanceof DvmAwareObject) {
            ((DvmAwareObject) value).initializeDvm(emulator, this, object);
        }
        if (global) {
            Map<Integer, ObjRef> map = weak ? weakGlobalObjectMap : globalObjectMap;
            ObjRef old = map.get(entry);
            if (old == null) {
                map.put(entry, new ObjRef(object, weak));
            } else {
                old.refCount++;
            }
        } else {
            localRefs.add(object);
        }
        return ref;
    }

    private boolean isEntryOfAnother(DvmObject<?> object) {
        int entry = object.getRefEntry();
        ObjRef ref = findEntry(entry);
        DvmClass dvmClass = classRefMap.get(entry);
        return ref != null && ref.obj != object || dvmClass != null && dvmClass != object;
    }

    @Override
    public final int addLocalObject(DvmObject<?> object) {
        if (object == null) {
            return JNI_NULL;
        }

        return addObject(object, false, false);
    }

    @Override
    public final int addGlobalObject(DvmObject<?> object) {
        if (object == null) {
            return JNI_NULL;
        }

        return addObject(object, true, false);
    }

    /**
     * Replace the objects among the arguments of a native method by the jobjects the runtime passes.
     */
    final void toReferences(List<Object> args) {
        List<DvmObject<?>> objects = new ArrayList<>();
        for (Object arg : args) {
            if (arg instanceof DvmObject) {
                objects.add((DvmObject<?>) arg);
            }
        }
        UnidbgPointer references = getMembers().pushHandleScope(objects);
        int index = 0;
        for (ListIterator<Object> iterator = args.listIterator(); iterator.hasNext(); ) {
            Object arg = iterator.next();
            if (!(arg instanceof DvmObject)) {
                continue;
            }
            DvmObject<?> object = (DvmObject<?>) arg;
            int ref = addLocalObject(object);
            if (references == null) {
                iterator.set(ref);
            } else {
                long address = references.peer + index++ * 4L;
                localRefs.addArgument((int) address, object);
                iterator.set(UnidbgPointer.pointer(emulator, address));
            }
        }
    }

    /**
     * @return the entry number of the object of a jobject, 0 for null, -1 when it is no reference.
     */
    private int getEntry(int ref) {
        if (ref == JNI_NULL || IndirectRef.getKind(ref) != IndirectRef.HANDLE_SCOPE) {
            return IndirectRef.getEntry(ref);
        }
        DvmObject<?> object = localRefs.getArgument(ref);
        return object == null ? -1 : object.getRefEntry();
    }

    /**
     * Whatever the kind of the reference: {@link DvmObject#hashCode()} is a local one for an object that is global too.
     */
    private ObjRef findEntry(int entry) {
        ObjRef objRef = localRefs.get(entry);
        if (objRef == null) {
            objRef = globalObjectMap.get(entry);
        }
        return objRef == null ? weakGlobalObjectMap.get(entry) : objRef;
    }

    @SuppressWarnings("unchecked")
    @Override
    public final <T extends DvmObject<?>> T getObject(int ref) {
        ObjRef objRef = findEntry(getEntry(ref));
        return objRef == null ? null : (T) objRef.obj;
    }

    final DvmObject<?> getObject(UnidbgPointer ref) {
        return getObject((int) UnidbgPointer.nativeValue(ref));
    }

    final boolean isSameObject(UnidbgPointer ref1, UnidbgPointer ref2) {
        return getEntry((int) UnidbgPointer.nativeValue(ref1)) == getEntry((int) UnidbgPointer.nativeValue(ref2)) ||
                ref1 != null && ref2 != null && getIdentity(getObject(ref1)) == getIdentity(getObject(ref2));
    }

    /**
     * @return what two references have in common that are to the same object. For one of the host it is that one: each call of
     * Java that gives it makes another {@link DvmObject}.
     */
    private static Object getIdentity(DvmObject<?> object) {
        return object instanceof ProxyDvmObject || object instanceof StringObject || object instanceof PrimitiveArray ? object.getValue() : object;
    }

    final int monitorEnter(RegisterContext context) {
        DvmObject<?> object = getObject(context.getPointerArg(1));
        if (log.isDebugEnabled()) {
            log.debug("MonitorEnter obj={}, LR={}", object, context.getLRPointer());
        }
        return monitors.enter(getIdentity(object));
    }

    final int monitorExit(RegisterContext context) {
        DvmObject<?> object = getObject(context.getPointerArg(1));
        if (log.isDebugEnabled()) {
            log.debug("MonitorExit obj={}, LR={}", object, context.getLRPointer());
        }
        if (monitors.exit(getIdentity(object))) {
            return JNI_OK;
        }
        String message = "unlock of unowned monitor on object of type '" + object.getObjectType().getName() + "'";
        log.warn("{}, LR={}", message, context.getLRPointer());
        throwException(ProxyDvmObject.createObject(this, new IllegalMonitorStateException(message)));
        return JNI_ERR;
    }

    private static boolean isBadVersion(int version) {
        return version != JNI_VERSION_1_2 && version != JNI_VERSION_1_4 && version != JNI_VERSION_1_6;
    }

    final int getEnv(RegisterContext context) {
        Pointer env = context.getPointerArg(1);
        int version = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("GetEnv env={}, version=0x{}, LR={}", env, Integer.toHexString(version), context.getLRPointer());
        }
        if (isBadVersion(version) && version != JNI_VERSION_1_1) {
            log.warn("GetEnv with a version that Android does not have: 0x{}, LR={}", Integer.toHexString(version), context.getLRPointer());
            return JNI_EVERSION;
        }
        boolean attached = localRefs.isAttached();
        env.setPointer(0, attached ? getJNIEnv() : null);
        return attached ? JNI_OK : JNI_EDETACHED;
    }

    final int attachCurrentThread(RegisterContext context) {
        Pointer env = context.getPointerArg(1);
        Pointer args = context.getPointerArg(2); // JavaVMAttachArgs: the version, the name and the group
        if (log.isDebugEnabled()) {
            log.debug("AttachCurrentThread env={}, args={}, LR={}", env, args, context.getLRPointer());
        }
        if (!localRefs.isAttached()) {
            if (args != null && isBadVersion(args.getInt(0))) {
                log.warn("AttachCurrentThread with a version that Android does not have: 0x{}, LR={}", Integer.toHexString(args.getInt(0)), context.getLRPointer());
                return JNI_EVERSION;
            }
            Pointer name = args == null ? null : args.getPointer(emulator.getPointerSize());
            String threadName = localRefs.attachCurrentThread(name == null ? null : name.getString(0));
            boolean cutsBeginning = threadName.indexOf('.') != -1 && threadName.indexOf('@') == -1; // of the name of a class
            ((AndroidSyscallHandler) emulator.getSyscallHandler()).setThreadName(AndroidSyscallHandler.getCurrentThreadId(emulator),
                    cutsBeginning ? threadName.substring(Math.max(threadName.length() - AndroidSyscallHandler.MAX_THREAD_NAME, 0)) : threadName);
        }
        env.setPointer(0, getJNIEnv());
        return JNI_OK;
    }

    final int detachCurrentThread(RegisterContext context) {
        if (log.isDebugEnabled()) {
            log.debug("DetachCurrentThread LR={}", context.getLRPointer());
        }
        if (!localRefs.isAttached()) {
            return JNI_ERR;
        }
        if (localRefs.detachCurrentThread()) {
            monitors.exitAll();
        }
        return JNI_OK;
    }

    /**
     * @return the object with the number of its global references that are left, null when it had none.
     */
    final ObjRef deleteGlobalRef(int ref) {
        return deleteRef(globalObjectMap, ref);
    }

    final ObjRef deleteWeakGlobalRef(int ref) {
        return deleteRef(weakGlobalObjectMap, ref);
    }

    private ObjRef deleteRef(Map<Integer, ObjRef> references, int ref) {
        int entry = getEntry(ref);
        ObjRef objRef = references.get(entry);
        if (objRef != null) {
            objRef.refCount--;
            if (objRef.refCount <= 0) {
                references.remove(entry);
                localRefs.free(objRef.obj);
            }
        }
        return objRef;
    }

    final int getObjectRefType(int ref) {
        int entry = getEntry(ref);
        int kind = IndirectRef.getKind(ref);
        switch (kind) {
            case IndirectRef.GLOBAL:
                return globalObjectMap.containsKey(entry) ? kind : JNIInvalidRefType;
            case IndirectRef.WEAK_GLOBAL:
                return weakGlobalObjectMap.containsKey(entry) ? kind : JNIInvalidRefType;
            default: // a reference in a handle scope is a local one
                return findEntry(entry) != null ? JNILocalRefType : JNIInvalidRefType;
        }
    }

    @Override
    public final DvmClass findClass(String className) {
        return classMap.get(className);
    }

    /**
     * @return the class of a jclass, null when it is not the reference of a class.
     */
    final DvmClass getDvmClass(UnidbgPointer clazz) {
        return classRefMap.get(getEntry((int) UnidbgPointer.nativeValue(clazz)));
    }

    /**
     * Checks what JNI_OnLoad of a library returned.
     */
    final void checkVersion(int version, String soName) {
        if (version != JNI_VERSION_1_1 &&
                version != JNI_VERSION_1_2 &&
                version != JNI_VERSION_1_4 &&
                version != JNI_VERSION_1_6 &&
                version != JNI_VERSION_1_8) {
            if (log.isTraceEnabled()) {
                emulator.attach().debug("Illegal JNI version: 0x" + Integer.toHexString(version));
            }
            String msg = "Illegal JNI version: 0x" + Integer.toHexString(version);
            RuntimeException failure = emulator.getFailure();
            if (failure != null) {
                throw new IllegalStateException(msg + ", because JNI_OnLoad of " + soName + " failed: " + failure, failure);
            }
            throw new IllegalStateException(msg + ", returned by JNI_OnLoad of " + soName);
        }
    }

    /**
     * @return where an APK has libraries for this process, the best ones first
     */
    final String[] getLibraryDirectories() {
        return emulator.is64Bit() ? new String[]{"lib/arm64-v8a"} : new String[]{"lib/armeabi-v7a", "lib/armeabi"};
    }

    final byte[] loadLibraryData(Apk apk, String soName) {
        for (String directory : getLibraryDirectories()) {
            byte[] data = apk.getFileData(directory + "/" + soName);
            if (data != null) {
                log.debug("resolve {} library: {}", directory, soName);
                return data;
            }
        }
        return null;
    }

    @Override
    public final List<String> getApkPaths() {
        return installedApp.getApkPaths();
    }

    @Override
    public final String getLibraryDirectory() {
        return installedApp.getLibraryDirectory();
    }

    @Override
    public LibraryFile findLibrary(String soName) {
        if (apk == null) {
            throw new UnsupportedOperationException("There is no APK to find " + soName + " in");
        }

        LibraryFile libraryFile = findLibrary(apk, soName);
        if (libraryFile != null) {
            return libraryFile;
        }
        File config = new File(apk.getParentFile(), emulator.is64Bit() ? "config.arm64_v8a.apk" : "config.armeabi_v7a.apk");
        if (config.canRead()) {
            libraryFile = findLibrary(ApkFactory.createApk(config), soName);
        }
        for (Iterator<Apk> iterator = getSplits().iterator(); libraryFile == null && iterator.hasNext(); ) {
            libraryFile = findLibrary(iterator.next(), soName);
        }
        return libraryFile;
    }

    private List<Apk> splits;

    private List<Apk> getSplits() {
        if (splits == null) {
            splits = ApkFactory.findSplits(apk);
        }
        return splits;
    }

    /**
     * @return the APK, and the others that are installed with it
     */
    final List<Apk> getApks() {
        List<Apk> apks = new ArrayList<>();
        apks.add(apk);
        apks.addAll(getSplits());
        return apks;
    }

    @Override
    public final DalvikModule loadLibrary(String libname, boolean forceCallInit) {
        String soName = "lib" + libname + ".so";
        LibraryFile libraryFile = findLibrary(soName);
        if (libraryFile == null) {
            throw new IllegalStateException("load library failed: " + libname);
        }
        Module module = emulator.getMemory().load(libraryFile, forceCallInit);
        return new DalvikModule(this, module);
    }

    @Override
    public final DalvikModule loadLibrary(String libname, byte[] raw, boolean forceCallInit) {
        if (raw == null || raw.length == 0) {
            throw new IllegalArgumentException();
        }
        Module module = emulator.getMemory().load(new ElfLibraryRawFile(libname, raw, emulator.is64Bit()), forceCallInit);
        return new DalvikModule(this, module);
    }

    private ApkLibraryFile findLibrary(Apk apk, String soName) {
        byte[] libData = loadLibraryData(apk, soName);
        if (libData == null) {
            return null;
        }

        return new ApkLibraryFile(this, apk, soName, libData, apk.getPackageName(), emulator.is64Bit());
    }

    @Override
    public CertificateMeta[] getSignatures() {
        return apk == null ? null : apk.getSignatures();
    }

    @Override
    public String getPackageName() {
        return apk == null ? null : apk.getPackageName();
    }

    @Override
    public String getManifestXml() {
        return apk == null ? null : apk.getManifestXml();
    }

    @Override
    public byte[] openAsset(String fileName) {
        if (assetResolver != null) {
            byte[] bytes = assetResolver.resolveAsset(fileName);
            if (bytes != null) {
                return bytes;
            }
        }

        if (apk == null) {
            return null;
        }
        byte[] asset = apk.openAsset(fileName);
        for (Iterator<Apk> iterator = getSplits().iterator(); asset == null && iterator.hasNext(); ) {
            asset = iterator.next().openAsset(fileName);
        }
        return asset;
    }

    @Override
    public byte[] unzip(String path) {
        if (path.length() > 1 && path.charAt(0) == '/') {
            path = path.substring(1);
        }
        return apk == null ? null : apk.getFileData(path);
    }

    private AssetResolver assetResolver;

    @Override
    public void setAssetResolver(AssetResolver assetResolver) {
        this.assetResolver = assetResolver;
    }

    @Override
    public final String getVersionName() {
        return apk == null ? null : apk.getVersionName();
    }

    @Override
    public long getVersionCode() {
        return apk == null ? 0 : apk.getVersionCode();
    }

    @Override
    public final DalvikModule loadLibrary(File elfFile, boolean forceCallInit) {
        Module module = emulator.getMemory().load(new ElfLibraryFile(elfFile, emulator.is64Bit()), forceCallInit);
        return new DalvikModule(this, module);
    }

    @Override
    public final void printMemoryInfo() {
        System.gc();
        MemoryMXBean memoryMXBean = ManagementFactory.getMemoryMXBean();
        MemoryUsage heap = memoryMXBean.getHeapMemoryUsage();
        MemoryUsage nonHeap = memoryMXBean.getNonHeapMemoryUsage();
        Map<Integer, ObjRef> map = new HashMap<>(globalObjectMap);
        for (Integer key : classRefMap.keySet()) {
            map.remove(key);
        }
        System.err.println("globalObjectSize=" + globalObjectMap.size() + ", localObjectSize=" + localRefs.size() + ", weakGlobalObjectSize=" + weakGlobalObjectMap.size() + ", classSize=" + classMap.size() + ", globalObjectSize=" + map.size());
        System.err.println("heap: " + memoryUsage(heap) + ", nonHeap: " + memoryUsage(nonHeap));
    }

    private String toMB(long memory) {
        return (memory * 100 / (1024 * 1024)) / 100F + "MB";
    }

    private String memoryUsage(MemoryUsage usage) {
        return "init=" + toMB(usage.getInit()) + ", used="
                + toMB(usage.getUsed()) + ", committed="
                + toMB(usage.getCommitted()) + ", max="
                + toMB(usage.getMax());
    }

    @Override
    public void callJNI_OnLoad(Emulator<?> emulator, Module module) {
        new DalvikModule(this, module).callJNI_OnLoad(emulator);
    }

    final int newDirectByteBuffer(RegisterContext context, long capacity) {
        UnidbgPointer address = context.getPointerArg(1);
        if (log.isDebugEnabled()) {
            log.debug("NewDirectByteBuffer address={}, capacity={}", address, capacity);
        }
        if (verbose || verboseMethodOperation) {
            System.out.printf("JNIEnv->NewDirectByteBuffer(%s, %d) was called from %s%n", address, capacity, context.getLRPointer());
        }
        return addLocalObject(new DirectByteBuffer(this, address, Math.toIntExact(capacity)));
    }

    final long getDirectBufferAddress(RegisterContext context) {
        DirectByteBuffer buffer = getDirectBuffer(context, "GetDirectBufferAddress");
        UnidbgPointer address = buffer == null ? null : buffer.getValue();
        if (verbose || verboseFieldOperation) {
            System.out.printf("JNIEnv->GetDirectBufferAddress(%s) => %s was called from %s%n", buffer, address, context.getLRPointer());
        }
        return UnidbgPointer.nativeValue(address);
    }

    final long getDirectBufferCapacity(RegisterContext context) {
        DirectByteBuffer buffer = getDirectBuffer(context, "GetDirectBufferCapacity");
        long capacity = buffer == null ? -1 : buffer.capacity();
        if (verbose || verboseFieldOperation) {
            System.out.printf("JNIEnv->GetDirectBufferCapacity(%s) => %d was called from %s%n", buffer, capacity, context.getLRPointer());
        }
        return capacity;
    }

    /**
     * @return null when the object is not a direct buffer, which native code is told as on a device.
     */
    private DirectByteBuffer getDirectBuffer(RegisterContext context, String function) {
        DvmObject<?> object = getObject(context.getIntArg(1));
        if (object instanceof DirectByteBuffer) {
            return (DirectByteBuffer) object;
        }
        log.warn("{} of an object that is not a DirectByteBuffer: {}, value={}, LR={}", function, object, object == null ? null : object.getValue(), context.getLRPointer());
        return null;
    }

    @Override
    public AndroidEmulator getEmulator() {
        return emulator;
    }
}
