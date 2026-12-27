package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.linux.GuestFile;
import com.github.unidbg.linux.android.SystemProperties;
import com.github.unidbg.linux.android.dvm.api.ApplicationInfo;
import com.github.unidbg.linux.android.dvm.api.AssetManager;
import com.github.unidbg.linux.android.dvm.api.Binder;
import com.github.unidbg.linux.android.dvm.api.Bundle;
import com.github.unidbg.linux.android.dvm.api.ClassLoader;
import com.github.unidbg.linux.android.dvm.api.DirectByteBuffer;
import com.github.unidbg.linux.android.dvm.api.PackageInfo;
import com.github.unidbg.linux.android.dvm.api.ServiceManager;
import com.github.unidbg.linux.android.dvm.api.Signature;
import com.github.unidbg.linux.android.dvm.api.SystemService;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.linux.android.dvm.array.CharArray;
import com.github.unidbg.linux.android.dvm.jni.JavaClasses;
import com.github.unidbg.linux.android.dvm.wrapper.DvmBoolean;
import com.github.unidbg.linux.android.dvm.wrapper.DvmInteger;
import net.dongliu.apk.parser.bean.CertificateMeta;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.FileWriter;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * What {@link AbstractJni} answers, whichever function of the JNI asks: what a class of Android tells that follows from the
 * APK, the system libraries and the process. The classes of Java are {@link JavaClasses}. Anything else throws an
 * {@link UnsupportedOperationException} with the signature: it depends on the phone.
 */
final class AndroidClasses {

    private static final Logger log = LoggerFactory.getLogger(AndroidClasses.class);

    private static final String CONTEXT = "android/content/Context";
    private static final String RESOURCES = "android/content/res/Resources";

    /**
     * Classes that have all the methods of Context. Those of an app do when resolveClass was told of their super class.
     */
    private static final Set<String> CONTEXTS = new HashSet<>(Arrays.asList(CONTEXT, "android/content/ContextWrapper", "android/view/ContextThemeWrapper",
            "android/app/Application", "android/app/Activity", "android/app/Service", "android/app/ContextImpl"));

    private static final Set<String> CLASS_LOADERS = new HashSet<>(Arrays.asList("java/lang/ClassLoader", "dalvik/system/BaseDexClassLoader", "dalvik/system/PathClassLoader"));

    private static final String STORAGE = "/storage/emulated/0";

    private static final String UNKNOWN = "unknown";

    /**
     * The strings of android.os.Build and the properties that they are.
     */
    private static final Map<String, String> BUILD = new HashMap<>();

    static {
        BUILD.put("ID", "ro.build.id");
        BUILD.put("DISPLAY", "ro.build.display.id");
        BUILD.put("PRODUCT", "ro.product.name");
        BUILD.put("DEVICE", "ro.product.device");
        BUILD.put("BOARD", "ro.product.board");
        BUILD.put("MANUFACTURER", "ro.product.manufacturer");
        BUILD.put("BRAND", "ro.product.brand");
        BUILD.put("MODEL", "ro.product.model");
        BUILD.put("SOC_MANUFACTURER", "ro.soc.manufacturer");
        BUILD.put("SOC_MODEL", "ro.soc.model");
        BUILD.put("BOOTLOADER", "ro.bootloader");
        BUILD.put("RADIO", "gsm.version.baseband");
        BUILD.put("HARDWARE", "ro.hardware");
        BUILD.put("SKU", "ro.boot.hardware.sku");
        BUILD.put("ODM_SKU", "ro.boot.product.hardware.sku");
        BUILD.put("TYPE", "ro.build.type");
        BUILD.put("TAGS", "ro.build.tags");
        BUILD.put("USER", "ro.build.user");
        BUILD.put("HOST", "ro.build.host");
    }

    private AndroidClasses() {
    }

    private static UnsupportedOperationException unsupported(String signature) {
        return new UnsupportedOperationException(signature);
    }

    private static AndroidSyscallHandler getSyscallHandler(BaseVM vm) {
        return (AndroidSyscallHandler) vm.getEmulator().getSyscallHandler();
    }

    private static int getUid(BaseVM vm) {
        return getSyscallHandler(vm).getCredentials().getUid();
    }

    private static DvmObject<?> newString(BaseVM vm, String value) {
        return value == null ? null : new StringObject(vm, value);
    }

    static String getString(VarArg args, int index) {
        DvmObject<?> object = args.getObjectArg(index);
        return object == null ? null : (String) object.getValue();
    }

    static Object throwException(BaseVM vm, String className, String message) {
        vm.throwException(vm.resolveClass(className).newObject(message));
        return null;
    }

    private static boolean isContext(BaseVM vm, DvmObject<?> object, String className) {
        DvmClass context = vm.findClass(CONTEXT);
        return CONTEXTS.contains(className) || context != null && vm.getObjectType(object).isInstance(context);
    }

    /**
     * @return the object, or the boxed value of a primitive type
     */
    static Object call(BaseVM vm, DvmObject<?> object, String signature, VarArg args) {
        int index = signature.indexOf("->");
        String className = signature.substring(0, index), member = signature.substring(index + 2);
        if (member.equals("getClass()Ljava/lang/Class;")) {
            return vm.getObjectType(object);
        }
        if (vm.getPackageName() != null && isContext(vm, object, className)) {
            String path = getAppPath(vm, member, args);
            if (path != null) {
                return JavaFiles.newFile(vm, path);
            }
        }
        if (object.getValue() instanceof Preferences) {
            return ((Preferences) object.getValue()).call(signature, member, args);
        }
        if (object.getValue() instanceof Preferences.Editor) {
            return ((Preferences.Editor) object.getValue()).call(object, signature, member, args);
        }
        if (object.getValue() instanceof File) {
            return JavaFiles.call(vm, object, signature, member, args);
        }
        if (object instanceof AssetManager) {
            return AppResources.callAssets(vm, signature, member, args);
        }
        if (className.equals(RESOURCES)) {
            requirePackage(vm, signature);
            return vm.runningApp.getResources().call(signature, member, args);
        }
        if (isContext(vm, object, className)) {
            className = CONTEXT;
        } else if (CLASS_LOADERS.contains(className)) {
            className = "java/lang/ClassLoader";
        }
        switch (className + "->" + member) {
            case "android/content/Context->getApplicationContext()Landroid/content/Context;":
            case "android/content/Context->getApplication()Landroid/app/Application;":
            case "android/app/ActivityThread->getApplication()Landroid/app/Application;":
                return vm.runningApp.getApplication();
            case "android/content/Context->getBaseContext()Landroid/content/Context;":
                return vm.resolveClass("android/app/ContextImpl", vm.resolveClass(CONTEXT)).newObject(signature);
            case "android/content/Context->getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences;":
                requirePackage(vm, signature);
                return vm.runningApp.getPreferences(getString(args, 0));
            case "android/content/Context->getApplicationInfo()Landroid/content/pm/ApplicationInfo;":
                return new ApplicationInfo(vm);
            case "android/content/Context->getPackageName()Ljava/lang/String;":
                return newString(vm, requirePackage(vm, signature));
            case "android/content/Context->getPackageCodePath()Ljava/lang/String;":
            case "android/content/Context->getPackageResourcePath()Ljava/lang/String;":
                requirePackage(vm, signature);
                return new StringObject(vm, vm.installedApp.getBasePath());
            case "android/content/Context->openFileInput(Ljava/lang/String;)Ljava/io/FileInputStream;": {
                File file = getFile(vm, args, signature);
                return file == null ? null : JavaFiles.open(vm, FileInputStream.class, file, false);
            }
            case "android/content/Context->openFileOutput(Ljava/lang/String;I)Ljava/io/FileOutputStream;": {
                File file = getFile(vm, args, signature);
                return file == null ? null : JavaFiles.openOutput(vm, file, args.getIntArg(1));
            }
            case "android/content/Context->deleteFile(Ljava/lang/String;)Z": {
                File file = getFile(vm, args, signature);
                return file != null && JavaFiles.getGuestFile(vm, file).delete() == 0;
            }
            case "android/content/Context->fileList()[Ljava/lang/String;":
                requirePackage(vm, signature);
                return ArrayObject.newStringArray(vm, JavaFiles.getGuestFile(vm, new File(vm.runningApp.getFilesDirectory())).list().toArray(new String[0]));
            case "android/content/Context->getResources()Landroid/content/res/Resources;":
                requirePackage(vm, signature);
                return vm.resolveClass(RESOURCES).newObject(signature);
            case "android/content/Context->getString(I)Ljava/lang/String;":
            case "android/content/Context->getText(I)Ljava/lang/CharSequence;":
            case "android/content/Context->getColor(I)I":
                requirePackage(vm, signature);
                return vm.runningApp.getResources().call(signature, member, args);
            case "android/content/Context->getAssets()Landroid/content/res/AssetManager;":
                return new AssetManager(vm, signature);
            case "android/content/Context->getClassLoader()Ljava/lang/ClassLoader;":
            case "java/lang/Class->getClassLoader()Ljava/lang/ClassLoader;":
            case "java/lang/Thread->getContextClassLoader()Ljava/lang/ClassLoader;":
                return new ClassLoader(vm, signature);
            case "android/content/Context->getContentResolver()Landroid/content/ContentResolver;":
                return vm.resolveClass("android/content/ContentResolver").newObject(signature);
            case "android/content/Context->getPackageManager()Landroid/content/pm/PackageManager;":
                return vm.resolveClass("android/content/pm/PackageManager").newObject(signature);
            case "android/content/Context->getSystemService(Ljava/lang/String;)Ljava/lang/Object;":
                return new SystemService(vm, getString(args, 0));
            case "android/os/IServiceManager->getService(Ljava/lang/String;)Landroid/os/IBinder;":
                return ((ServiceManager) object).getService(vm, getString(args, 0));
            case "android/view/accessibility/AccessibilityManager->getEnabledAccessibilityServiceList(I)Ljava/util/List;":
                return new ArrayListObject(vm, Collections.emptyList());
            case "android/content/pm/PackageManager->getPackageInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;": {
                String packageName = getString(args, 0);
                int flags = args.getIntArg(1);
                if (log.isDebugEnabled()) {
                    log.debug("getPackageInfo packageName={}, flags=0x{}", packageName, Integer.toHexString(flags));
                }
                return new PackageInfo(vm, packageName, flags);
            }
            case "android/content/pm/PackageManager->getApplicationInfo(Ljava/lang/String;I)Landroid/content/pm/ApplicationInfo;":
                requireThisPackage(vm, getString(args, 0), signature);
                return new ApplicationInfo(vm);
            case "android/content/pm/PackageInfo->getLongVersionCode()J":
                requireThisPackage(vm, ((PackageInfo) object).getPackageName(), signature);
                return vm.getVersionCode();
            case "android/content/pm/SigningInfo->getApkContentsSigners()[Landroid/content/pm/Signature;":
                return getSignatures(vm, signature);
            case "android/content/pm/SigningInfo->hasMultipleSigners()Z":
                return vm.getSignatures().length > 1;
            case "android/content/pm/Signature->toByteArray()[B":
                return new ByteArray(vm, ((Signature) object).toByteArray());
            case "android/content/pm/Signature->toCharsString()Ljava/lang/String;":
                return new StringObject(vm, ((Signature) object).toCharsString());
            case "android/content/pm/Signature->toChars()[C":
                return new CharArray(vm, ((Signature) object).toCharsString().toCharArray());
            case "android/content/pm/Signature->hashCode()I":
                return ((Signature) object).getHashCode();
            case "android/os/Bundle->getInt(Ljava/lang/String;)I":
                return ((Bundle) object).getInt(getString(args, 0));
            case "java/lang/ClassLoader->loadClass(Ljava/lang/String;)Ljava/lang/Class;":
                return loadClass(vm, getString(args, 0));
            case "java/lang/Class->getName()Ljava/lang/String;":
                return new StringObject(vm, ((DvmClass) object).getName());
            case "java/lang/Class->getSimpleName()Ljava/lang/String;": {
                String name = ((DvmClass) object).getClassName();
                return new StringObject(vm, name.substring(Math.max(name.lastIndexOf('/'), name.lastIndexOf('$')) + 1));
            }
            case "java/lang/Thread->getName()Ljava/lang/String;":
                return newString(vm, vm.localRefs.getThreadName((Integer) object.getValue()));
            case "java/util/Enumeration->hasMoreElements()Z":
                if (object instanceof Enumeration) {
                    return ((Enumeration) object).hasMoreElements();
                }
                break;
            case "java/util/Enumeration->nextElement()Ljava/lang/Object;":
                if (object instanceof Enumeration) {
                    return ((Enumeration) object).nextElement();
                }
                break;
            case "java/io/FileInputStream->getFD()Ljava/io/FileDescriptor;":
            case "java/io/FileOutputStream->getFD()Ljava/io/FileDescriptor;":
                return vm.resolveClass("java/io/FileDescriptor").newObject(((GuestFile.Descriptor) object.getValue()).getFd());
        }
        DvmMethod method = getMethod(signature, args);
        if (className.equals(AppResources.ASSET_STREAM)) { // it has no methods of its own that an app calls
            method = new DvmMethod(vm.resolveClass("java/io/InputStream"), method.getMethodName(), method.getArgs(), false);
        }
        if (!method.isConstructor()) {
            return JavaClasses.call(vm, object, method, args);
        }
        if (vm.getObjectType(object) == method.getDvmClass() && !(object instanceof StringObject)) { // from AllocObject
            DvmObject<?> made = newObject(vm, method.getDvmClass(), signature, args);
            object.setValue(made == null ? null : made.getValue());
        } else if (!className.equals("java/lang/Object")) {
            throw unsupported(signature);
        }
        return null;
    }

    /**
     * @return the method with that signature, for which a harness that calls super may pass one of its own
     */
    private static DvmMethod getMethod(String signature, VarArg args) {
        if (!signature.equals(args.method.getSignature())) {
            throw unsupported(signature);
        }
        return args.method;
    }

    static String requirePackage(BaseVM vm, String signature) {
        String packageName = vm.getPackageName();
        if (packageName == null) {
            throw unsupported(signature);
        }
        return packageName;
    }

    private static void requireThisPackage(BaseVM vm, String packageName, String signature) {
        if (!requirePackage(vm, signature).equals(packageName)) {
            throw new UnsupportedOperationException(signature + " of " + packageName);
        }
    }

    private static ArrayObject getSignatures(BaseVM vm, String signature) {
        CertificateMeta[] metas = vm.getSignatures();
        if (metas == null) {
            throw unsupported(signature);
        }
        return ArrayObject.newObjectArray(vm.resolveClass("android/content/pm/Signature"), Arrays.stream(metas).map(meta -> new Signature(vm, meta)).toArray(DvmObject[]::new));
    }

    private static Object loadClass(BaseVM vm, String name) {
        String className = name.replace('.', '/');
        return vm.notFoundClassSet.contains(className) ? throwException(vm, "java/lang/ClassNotFoundException", name) : vm.resolveClass(className);
    }

    /**
     * @return the directory or file of the app that a method of Context gives, null for another method
     */
    private static String getAppPath(BaseVM vm, String method, VarArg args) {
        RunningApp app = vm.runningApp;
        final String shared = STORAGE + "/Android/";
        switch (method) {
            case "getDataDir()Ljava/io/File;":
                return app.getDataDirectory(null);
            case "getFilesDir()Ljava/io/File;":
                return app.getFilesDirectory();
            case "getCacheDir()Ljava/io/File;":
                return app.createDirectory(app.getDataDirectory("cache"));
            case "getCodeCacheDir()Ljava/io/File;":
                return app.createDirectory(app.getDataDirectory("code_cache"));
            case "getNoBackupFilesDir()Ljava/io/File;":
                return app.createDirectory(app.getDataDirectory("no_backup"));
            case "getDir(Ljava/lang/String;I)Ljava/io/File;":
                return app.createDirectory(app.getDataDirectory("app_" + getString(args, 0)));
            case "getFileStreamPath(Ljava/lang/String;)Ljava/io/File;":
                return app.getFilesDirectory() + "/" + getString(args, 0);
            case "getDatabasePath(Ljava/lang/String;)Ljava/io/File;":
                return app.createDirectory(app.getDataDirectory("databases")) + "/" + getString(args, 0);
            case "getExternalCacheDir()Ljava/io/File;":
                return app.createDirectory(shared + "data/" + vm.getPackageName() + "/cache");
            case "getExternalFilesDir(Ljava/lang/String;)Ljava/io/File;": {
                String type = getString(args, 0);
                return app.createDirectory(shared + "data/" + vm.getPackageName() + "/files" + (type == null ? "" : "/" + type));
            }
            case "getObbDir()Ljava/io/File;":
                return app.createDirectory(shared + "obb/" + vm.getPackageName());
            default:
                return null;
        }
    }

    static Object callStatic(BaseVM vm, DvmClass dvmClass, String signature, VarArg args) {
        switch (signature) {
            case "android/app/ActivityThread->currentActivityThread()Landroid/app/ActivityThread;":
                return dvmClass.newObject(null);
            case "android/app/ActivityThread->currentApplication()Landroid/app/Application;":
            case "android/app/AppGlobals->getInitialApplication()Landroid/app/Application;":
                return vm.runningApp.getApplication();
            case "android/app/ActivityThread->currentPackageName()Ljava/lang/String;":
            case "android/app/AppGlobals->getInitialPackage()Ljava/lang/String;":
                return new StringObject(vm, requirePackage(vm, signature));
            case "android/app/ActivityThread->currentProcessName()Ljava/lang/String;":
            case "android/app/Application->getProcessName()Ljava/lang/String;":
                return newString(vm, vm.getEmulator().getProcessName());
            case "com/android/internal/os/BinderInternal->getContextObject()Landroid/os/IBinder;":
                return new Binder(vm, signature);
            case "android/os/ServiceManagerNative->asInterface(Landroid/os/IBinder;)Landroid/os/IServiceManager;":
                return new ServiceManager(vm, signature);
            case "com/android/internal/telephony/ITelephony$Stub->asInterface(Landroid/os/IBinder;)Lcom/android/internal/telephony/ITelephony;":
                return args.getObjectArg(0);
            case "android/os/Environment->getExternalStorageDirectory()Ljava/io/File;":
                return JavaFiles.newFile(vm, STORAGE);
            case "android/os/Debug->isDebuggerConnected()Z":
                return false;
            case "android/os/Process->myPid()I":
            case "android/os/Binder->getCallingPid()I":
                return vm.getEmulator().getPid();
            case "android/os/Process->myUid()I":
            case "android/os/Binder->getCallingUid()I": // outside of a call from another process
                return getUid(vm);
            case "android/os/Process->is64Bit()Z":
                return vm.getEmulator().is64Bit();
            case "android/os/SystemClock->elapsedRealtime()J":
            case "android/os/SystemClock->uptimeMillis()J":
                return TimeUnit.NANOSECONDS.toMillis(getSyscallHandler(vm).getUptimeNanos());
            case "android/os/SystemClock->elapsedRealtimeNanos()J":
            case "java/lang/System->nanoTime()J":
                return getSyscallHandler(vm).getUptimeNanos();
            case "java/lang/System->currentTimeMillis()J":
                return getSyscallHandler(vm).getTimeMillis();
            case "java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String;":
                return newString(vm, getJavaProperty(vm, getString(args, 0), signature));
            case "android/os/SystemProperties->get(Ljava/lang/String;)Ljava/lang/String;":
                return new StringObject(vm, SystemProperties.of(vm.getEmulator()).get(getString(args, 0), ""));
            case "android/os/SystemProperties->get(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;":
                return newString(vm, SystemProperties.of(vm.getEmulator()).get(getString(args, 0), getString(args, 1)));
            case "android/text/TextUtils->isEmpty(Ljava/lang/CharSequence;)Z": {
                DvmObject<?> text = args.getObjectArg(0);
                return text == null || text.getValue() == null || text.getValue().toString().isEmpty();
            }
            case "android/util/Base64->encodeToString([BI)Ljava/lang/String;":
                return new StringObject(vm, new String(encodeBase64((byte[]) args.getObjectArg(0).getValue(), args.getIntArg(1)), StandardCharsets.US_ASCII));
            case "android/util/Base64->encode([BI)[B":
                return new ByteArray(vm, encodeBase64((byte[]) args.getObjectArg(0).getValue(), args.getIntArg(1)));
            case "android/util/Base64->decode(Ljava/lang/String;I)[B":
                return decodeBase64(vm, getString(args, 0).getBytes(StandardCharsets.UTF_8), args.getIntArg(1));
            case "android/util/Base64->decode([BI)[B":
                return decodeBase64(vm, (byte[]) args.getObjectArg(0).getValue(), args.getIntArg(1));
            case "android/preference/PreferenceManager->getDefaultSharedPreferences(Landroid/content/Context;)Landroid/content/SharedPreferences;":
            case "androidx/preference/PreferenceManager->getDefaultSharedPreferences(Landroid/content/Context;)Landroid/content/SharedPreferences;":
                return vm.runningApp.getPreferences(requirePackage(vm, signature) + "_preferences");
            case "java/lang/Thread->currentThread()Ljava/lang/Thread;":
                return vm.runningApp.getThread(AndroidSyscallHandler.getCurrentThreadId(vm.getEmulator()));
            case "java/io/File->createTempFile(Ljava/lang/String;Ljava/lang/String;)Ljava/io/File;":
                return JavaFiles.createTempFile(vm, getString(args, 0), getString(args, 1), getTemporaryDirectory(vm));
            case "java/io/File->createTempFile(Ljava/lang/String;Ljava/lang/String;Ljava/io/File;)Ljava/io/File;": {
                DvmObject<?> directory = args.getObjectArg(2);
                return JavaFiles.createTempFile(vm, getString(args, 0), getString(args, 1), directory == null ? getTemporaryDirectory(vm) : (File) directory.getValue());
            }
            case "java/lang/Class->forName(Ljava/lang/String;)Ljava/lang/Class;":
                return loadClass(vm, getString(args, 0));
            case "java/nio/charset/Charset->defaultCharset()Ljava/nio/charset/Charset;":
                return dvmClass.newObject(StandardCharsets.UTF_8);
            case "java/util/Locale->getDefault()Ljava/util/Locale;":
                return dvmClass.newObject(Locale.getDefault());
            case "java/nio/ByteBuffer->allocateDirect(I)Ljava/nio/ByteBuffer;":
                return DirectByteBuffer.allocate(vm, args.getIntArg(0));
            default:
                return JavaClasses.call(vm, null, getMethod(signature, args), args);
        }
    }

    /**
     * @return the one that openFileInput and the like have the name of, null for a name with a directory in it
     */
    private static File getFile(BaseVM vm, VarArg args, String signature) {
        requirePackage(vm, signature);
        String name = getString(args, 0);
        if (name.indexOf('/') != -1) {
            throwException(vm, "java/lang/IllegalArgumentException", "File " + name + " contains a path separator");
            return null;
        }
        return new File(vm.runningApp.getFilesDirectory(), name);
    }

    private static File getTemporaryDirectory(BaseVM vm) {
        return new File(getJavaProperty(vm, TEMPORARY_DIRECTORY, TEMPORARY_DIRECTORY));
    }

    private static final String TEMPORARY_DIRECTORY = "java.io.tmpdir";

    /**
     * Those that every phone has the same values for.
     */
    private static final Map<String, String> JAVA_PROPERTIES = new HashMap<>();

    static {
        final String vendor = "The Android Project", url = "http://www.android.com/";
        JAVA_PROPERTIES.put("java.vendor", vendor);
        JAVA_PROPERTIES.put("java.vendor.url", url);
        JAVA_PROPERTIES.put("java.version", "0");
        JAVA_PROPERTIES.put("java.class.version", "50.0");
        JAVA_PROPERTIES.put("java.compiler", "");
        JAVA_PROPERTIES.put("java.ext.dirs", "");
        JAVA_PROPERTIES.put("java.specification.name", "Dalvik Core Library");
        JAVA_PROPERTIES.put("java.specification.vendor", vendor);
        JAVA_PROPERTIES.put("java.specification.version", "0.9");
        JAVA_PROPERTIES.put("java.vm.name", "Dalvik");
        JAVA_PROPERTIES.put("java.vm.vendor", vendor);
        JAVA_PROPERTIES.put("java.vm.vendor.url", url);
        JAVA_PROPERTIES.put("java.vm.specification.name", "Dalvik Virtual Machine Specification");
        JAVA_PROPERTIES.put("java.vm.specification.vendor", vendor);
        JAVA_PROPERTIES.put("java.vm.specification.version", "0.9");
        JAVA_PROPERTIES.put("java.runtime.name", "Android Runtime");
        JAVA_PROPERTIES.put("java.runtime.version", "0.9");
        JAVA_PROPERTIES.put("file.encoding", "UTF-8");
        JAVA_PROPERTIES.put("file.separator", "/");
        JAVA_PROPERTIES.put("path.separator", ":");
        JAVA_PROPERTIES.put("line.separator", "\n");
        JAVA_PROPERTIES.put("user.dir", "/");
        JAVA_PROPERTIES.put("user.home", "");
        for (String protocol : new String[]{"http", "https"}) { // only the settings of a network can have a proxy
            JAVA_PROPERTIES.put(protocol + ".proxyHost", null);
            JAVA_PROPERTIES.put(protocol + ".proxyPort", null);
        }
    }

    /**
     * @return the properties of the VM that the system sets for every app
     */
    private static String getJavaProperty(BaseVM vm, String name, String signature) {
        if (JAVA_PROPERTIES.containsKey(name)) {
            return JAVA_PROPERTIES.get(name);
        }
        SystemProperties properties = SystemProperties.of(vm.getEmulator());
        switch (name) {
            case "java.vm.version":
                return getSyscallHandler(vm).getSdk() < 21 ? "1.6.0" : "2.1.0";
            case TEMPORARY_DIRECTORY:
                return vm.getPackageName() == null ? "/tmp" : vm.runningApp.createDirectory(vm.runningApp.getDataDirectory("cache"));
            case "os.name":
                return "Linux";
            case "os.version":
                return getSyscallHandler(vm).getKernelRelease(vm.getEmulator());
            case "os.arch":
                return getSyscallHandler(vm).getMachine(vm.getEmulator());
            case "http.agent": { // RuntimeInit.getDefaultUserAgent
                String model = "REL".equals(properties.get("ro.build.version.codename")) ? "; " + getBuildString(vm, "MODEL") : "";
                return "Dalvik/" + getJavaProperty(vm, "java.vm.version", signature) + " (Linux; U; Android " + properties.get("ro.build.version.release") + model + " Build/" + getBuildString(vm, "ID") + ")";
            }
            default:
                throw new UnsupportedOperationException(signature + " of " + name);
        }
    }

    private static final int NO_PADDING = 1, NO_WRAP = 2, CRLF = 4, URL_SAFE = 8; // of android.util.Base64
    private static final int LINE_LENGTH = 76;

    /**
     * Every line ends with a line feed, also the last one.
     */
    private static byte[] encodeBase64(byte[] data, int flags) {
        String text = new String(((flags & URL_SAFE) != 0 ? Base64.getUrlEncoder() : Base64.getEncoder()).encode(data), StandardCharsets.US_ASCII);
        if ((flags & NO_PADDING) != 0) {
            text = text.replace("=", "");
        }
        if ((flags & NO_WRAP) == 0) {
            StringBuilder lines = new StringBuilder();
            for (int i = 0; i < text.length(); i += LINE_LENGTH) {
                lines.append(text, i, Math.min(i + LINE_LENGTH, text.length())).append((flags & CRLF) != 0 ? "\r\n" : "\n");
            }
            text = lines.toString();
        }
        return text.getBytes(StandardCharsets.US_ASCII);
    }

    /**
     * It skips what is not in the alphabet, and takes a text without padding.
     */
    private static Object decodeBase64(BaseVM vm, byte[] text, int flags) {
        boolean urlSafe = (flags & URL_SAFE) != 0;
        StringBuilder digits = new StringBuilder();
        for (byte c : text) {
            if (c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == (urlSafe ? '-' : '+') || c == (urlSafe ? '_' : '/') || c == '=') {
                digits.append((char) c);
            }
        }
        try {
            return new ByteArray(vm, (urlSafe ? Base64.getUrlDecoder() : Base64.getDecoder()).decode(digits.toString()));
        } catch (IllegalArgumentException e) {
            log.warn("Base64.decode of {}, flags=0x{}: {}", new String(text, StandardCharsets.UTF_8), Integer.toHexString(flags), e.getMessage());
            return throwException(vm, "java/lang/IllegalArgumentException", "bad base-64");
        }
    }

    private static final Map<String, Class<?>> STREAMS = new HashMap<>();

    static {
        for (Class<?> type : new Class<?>[]{FileInputStream.class, FileOutputStream.class, FileReader.class, FileWriter.class}) {
            STREAMS.put(type.getName().replace('.', '/'), type);
        }
    }

    static DvmObject<?> newObject(BaseVM vm, DvmClass dvmClass, String signature, VarArg args) {
        switch (signature) {
            case "java/lang/Integer-><init>(I)V":
                return DvmInteger.valueOf(vm, args.getIntArg(0));
            case "java/lang/Boolean-><init>(Z)V":
                return DvmBoolean.valueOf(vm, args.getIntArg(0) != 0);
            case "java/io/File-><init>(Ljava/lang/String;)V":
                return dvmClass.newObject(new File(getString(args, 0)));
            case "java/io/File-><init>(Ljava/lang/String;Ljava/lang/String;)V":
                return dvmClass.newObject(new File(getString(args, 0), getString(args, 1)));
            case "java/io/File-><init>(Ljava/io/File;Ljava/lang/String;)V":
                return dvmClass.newObject(new File((File) args.getObjectArg(0).getValue(), getString(args, 1)));
        }
        Class<?> stream = STREAMS.get(dvmClass.getClassName());
        if (stream == null) {
            return (DvmObject<?>) JavaClasses.call(vm, null, getMethod(signature, args), args);
        }
        String types = signature.substring(signature.indexOf('('));
        File file;
        switch (types.replace("Z)", ")")) {
            case "(Ljava/lang/String;)V":
                file = new File(getString(args, 0));
                break;
            case "(Ljava/io/File;)V":
                file = (File) args.getObjectArg(0).getValue();
                break;
            default:
                throw unsupported(signature);
        }
        return JavaFiles.open(vm, stream, file, types.contains("Z)") && args.getIntArg(1) != 0);
    }

    /**
     * @return an object whose value comes with the call of its constructor. That of a string cannot change.
     */
    static DvmObject<?> allocObject(DvmClass dvmClass, String signature) {
        if (dvmClass.getClassName().equals("java/io/File")) {
            return dvmClass.newObject(null);
        }
        if (!JavaClasses.has(dvmClass) || dvmClass.getClassName().equals("java/lang/String")) {
            throw unsupported(signature);
        }
        return JavaClasses.allocate(dvmClass);
    }

    private static final String STRING = ":Ljava/lang/String;";

    static Object getStaticField(BaseVM vm, DvmClass dvmClass, String signature) {
        String name = signature.substring(signature.indexOf("->") + 2, signature.indexOf(':'));
        switch (signature) {
            case "android/content/Context->TELEPHONY_SERVICE:Ljava/lang/String;":
                return new StringObject(vm, SystemService.TELEPHONY_SERVICE);
            case "android/content/Context->WIFI_SERVICE:Ljava/lang/String;":
                return new StringObject(vm, SystemService.WIFI_SERVICE);
            case "android/content/Context->CONNECTIVITY_SERVICE:Ljava/lang/String;":
                return new StringObject(vm, SystemService.CONNECTIVITY_SERVICE);
            case "android/content/Context->ACCESSIBILITY_SERVICE:Ljava/lang/String;":
                return new StringObject(vm, SystemService.ACCESSIBILITY_SERVICE);
            case "android/content/Context->KEYGUARD_SERVICE:Ljava/lang/String;":
                return new StringObject(vm, SystemService.KEYGUARD_SERVICE);
            case "android/content/Context->ACTIVITY_SERVICE:Ljava/lang/String;":
                return new StringObject(vm, SystemService.ACTIVITY_SERVICE);
            case "android/content/Context->LOCATION_SERVICE:Ljava/lang/String;":
                return new StringObject(vm, SystemService.LOCATION_SERVICE);
            case "android/content/Context->WINDOW_SERVICE:Ljava/lang/String;":
                return new StringObject(vm, SystemService.WINDOW_SERVICE);
            case "android/content/Context->SENSOR_SERVICE:Ljava/lang/String;":
                return new StringObject(vm, SystemService.SENSOR_SERVICE);
            case "android/content/Context->UI_MODE_SERVICE:Ljava/lang/String;":
                return new StringObject(vm, SystemService.UI_MODE_SERVICE);
            case "android/content/Context->DISPLAY_SERVICE:Ljava/lang/String;":
                return new StringObject(vm, SystemService.DISPLAY_SERVICE);
            case "android/content/Context->AUDIO_SERVICE:Ljava/lang/String;":
                return new StringObject(vm, SystemService.AUDIO_SERVICE);
            case "android/content/Context->INPUT_METHOD_SERVICE:Ljava/lang/String;":
                return new StringObject(vm, SystemService.INPUT_METHOD_SERVICE);
            case "android/content/pm/PackageManager->GET_SIGNATURES:I":
                return 0x40;
            case "android/content/pm/PackageManager->GET_SIGNING_CERTIFICATES:I":
                return 0x8000000;
            case "android/util/Base64->DEFAULT:I":
                return 0;
            case "android/util/Base64->NO_PADDING:I":
                return NO_PADDING;
            case "android/util/Base64->NO_WRAP:I":
                return NO_WRAP;
            case "android/util/Base64->CRLF:I":
                return CRLF;
            case "android/util/Base64->URL_SAFE:I":
                return URL_SAFE;
            case "java/lang/Void->TYPE:Ljava/lang/Class;":
                return vm.resolveClass("void");
            case "java/lang/Boolean->TYPE:Ljava/lang/Class;":
                return vm.resolveClass("boolean");
            case "java/lang/Byte->TYPE:Ljava/lang/Class;":
                return vm.resolveClass("byte");
            case "java/lang/Character->TYPE:Ljava/lang/Class;":
                return vm.resolveClass("char");
            case "java/lang/Short->TYPE:Ljava/lang/Class;":
                return vm.resolveClass("short");
            case "java/lang/Integer->TYPE:Ljava/lang/Class;":
                return vm.resolveClass("int");
            case "java/lang/Long->TYPE:Ljava/lang/Class;":
                return vm.resolveClass("long");
            case "java/lang/Float->TYPE:Ljava/lang/Class;":
                return vm.resolveClass("float");
            case "java/lang/Double->TYPE:Ljava/lang/Class;":
                return vm.resolveClass("double");
            case "java/io/File->separator:Ljava/lang/String;":
                return new StringObject(vm, "/");
            case "java/io/File->pathSeparator:Ljava/lang/String;":
                return new StringObject(vm, ":");
            case "java/io/File->separatorChar:C":
                return '/';
            case "java/io/File->pathSeparatorChar:C":
                return ':';
        }
        switch (dvmClass.getClassName()) {
            case "android/os/Build":
                return getBuildField(vm, name, signature);
            case "android/os/Build$VERSION":
                return getVersionField(vm, name, signature);
            default:
                return JavaClasses.getStaticField(vm, dvmClass, signature);
        }
    }

    private static String getBuildString(BaseVM vm, String name) {
        return SystemProperties.of(vm.getEmulator()).get(BUILD.get(name), UNKNOWN);
    }

    /**
     * As the class reads them from the system properties.
     */
    private static Object getBuildField(BaseVM vm, String name, String signature) {
        SystemProperties properties = SystemProperties.of(vm.getEmulator());
        int sdk = getSyscallHandler(vm).getSdk();
        if (BUILD.containsKey(name)) {
            return new StringObject(vm, getBuildString(vm, name));
        }
        switch (name) {
            case "UNKNOWN":
                return new StringObject(vm, UNKNOWN);
            case "FINGERPRINT":
                return new StringObject(vm, properties.get("ro.build.fingerprint", UNKNOWN));
            case "SERIAL": // of an app for a newer Android it is not the number
                return new StringObject(vm, sdk < 28 ? properties.get("ro.serialno", UNKNOWN) : UNKNOWN);
            case "TIME":
                return Long.parseLong(properties.get("ro.build.date.utc")) * 1000;
            case "CPU_ABI":
                return new StringObject(vm, sdk < 21 ? properties.get("ro.product.cpu.abi", UNKNOWN) : getAbis(vm)[0]);
            case "CPU_ABI2":
                return new StringObject(vm, sdk < 21 ? properties.get("ro.product.cpu.abi2", UNKNOWN) : getAbis(vm).length > 1 ? getAbis(vm)[1] : "");
            case "SUPPORTED_ABIS":
                return ArrayObject.newStringArray(vm, getAbis(vm, "ro.product.cpu.abilist"));
            case "SUPPORTED_32_BIT_ABIS":
                return ArrayObject.newStringArray(vm, getAbis(vm, "ro.product.cpu.abilist32"));
            case "SUPPORTED_64_BIT_ABIS":
                return ArrayObject.newStringArray(vm, getAbis(vm, "ro.product.cpu.abilist64"));
            default:
                throw unsupported(signature);
        }
    }

    /**
     * @return those of processes like this one
     */
    private static String[] getAbis(BaseVM vm) {
        return getAbis(vm, vm.getEmulator().is64Bit() ? "ro.product.cpu.abilist64" : "ro.product.cpu.abilist32");
    }

    private static String[] getAbis(BaseVM vm, String property) {
        String list = SystemProperties.of(vm.getEmulator()).get(property, "");
        return list.isEmpty() ? new String[0] : list.split(",");
    }

    private static Object getVersionField(BaseVM vm, String name, String signature) {
        SystemProperties properties = SystemProperties.of(vm.getEmulator());
        switch (name) {
            case "RELEASE":
                return new StringObject(vm, properties.get("ro.build.version.release", UNKNOWN));
            case "RELEASE_OR_CODENAME":
                return new StringObject(vm, properties.get("ro.build.version.release_or_codename", UNKNOWN));
            case "INCREMENTAL":
                return new StringObject(vm, properties.get("ro.build.version.incremental", UNKNOWN));
            case "CODENAME":
                return new StringObject(vm, properties.get("ro.build.version.codename", UNKNOWN));
            case "SDK":
                return new StringObject(vm, properties.get("ro.build.version.sdk", UNKNOWN));
            case "BASE_OS":
                return new StringObject(vm, properties.get("ro.build.version.base_os", ""));
            case "SECURITY_PATCH":
                return new StringObject(vm, properties.get("ro.build.version.security_patch", ""));
            case "SDK_INT":
                return Integer.parseInt(properties.get("ro.build.version.sdk", "0"));
            case "PREVIEW_SDK_INT":
                return Integer.parseInt(properties.get("ro.build.version.preview_sdk", "0"));
            default:
                throw unsupported(signature);
        }
    }

    static Object getField(BaseVM vm, DvmObject<?> object, String signature) {
        if (object instanceof PackageInfo && ((PackageInfo) object).getPackageName().equals(vm.getPackageName())) {
            switch (signature) {
                case "android/content/pm/PackageInfo->packageName:Ljava/lang/String;":
                    return new StringObject(vm, vm.getPackageName());
                case "android/content/pm/PackageInfo->versionName:Ljava/lang/String;":
                    return newString(vm, vm.getVersionName());
                case "android/content/pm/PackageInfo->applicationInfo:Landroid/content/pm/ApplicationInfo;":
                    return new ApplicationInfo(vm);
                case "android/content/pm/PackageInfo->signatures:[Landroid/content/pm/Signature;":
                    return getSignatures(vm, signature);
                case "android/content/pm/PackageInfo->signingInfo:Landroid/content/pm/SigningInfo;":
                    return vm.resolveClass("android/content/pm/SigningInfo").newObject(signature);
            }
        }
        if (object instanceof ApplicationInfo && vm.getPackageName() != null) {
            switch (signature) {
                case "android/content/pm/ApplicationInfo->packageName:Ljava/lang/String;":
                    return new StringObject(vm, vm.getPackageName());
                case "android/content/pm/ApplicationInfo->sourceDir:Ljava/lang/String;":
                case "android/content/pm/ApplicationInfo->publicSourceDir:Ljava/lang/String;":
                    return new StringObject(vm, vm.installedApp.getBasePath());
                case "android/content/pm/ApplicationInfo->nativeLibraryDir:Ljava/lang/String;":
                    return new StringObject(vm, vm.installedApp.getLibraryDirectory());
                case "android/content/pm/ApplicationInfo->dataDir:Ljava/lang/String;":
                    return new StringObject(vm, vm.runningApp.getDataDirectory(null));
                case "android/content/pm/ApplicationInfo->uid:I":
                    return getUid(vm);
            }
        }
        if ("android/content/pm/PackageInfo->versionCode:I".equals(signature)) {
            return (int) vm.getVersionCode();
        }
        if ("java/io/FileDescriptor->descriptor:I".equals(signature) || WRAPPER_VALUES.contains(signature)) {
            return object.getValue();
        }
        throw unsupported(signature);
    }

    /**
     * Private fields, which native code can read instead of a call of intValue().
     */
    private static final Set<String> WRAPPER_VALUES = new HashSet<>(Arrays.asList("java/lang/Boolean->value:Z", "java/lang/Byte->value:B",
            "java/lang/Character->value:C", "java/lang/Short->value:S", "java/lang/Integer->value:I", "java/lang/Long->value:J",
            "java/lang/Float->value:F", "java/lang/Double->value:D"));

}
