package com.github.unidbg.art;

import com.github.unidbg.AbstractApp;
import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.frida.FridaGadget;
import com.github.unidbg.linux.android.AndroidAppBuilder;
import com.github.unidbg.linux.android.SystemPropertyHook;
import com.github.unidbg.linux.android.SystemPropertyProvider;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.apk.Apk;
import com.github.unidbg.linux.android.dvm.apk.ApkFactory;
import com.github.unidbg.linux.file.SimpleFileIO;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

/**
 * An APK, a JAR or a DEX file whose Java code runs with the runtime and the classes of Android 16:
 * <pre>
 * try (ArtApp app = ArtApp.open("app.apk")) {
 *     String sign = app.callStatic("com/example/Sign", "sign(Ljava/lang/String;)Ljava/lang/String;", "text");
 * }
 * </pre>
 * The files of the system come from a {@link SystemImage}, which is downloaded when it is not there yet. Only 64-bit code runs.
 */
public final class ArtApp extends AbstractApp<AndroidFileIO, AndroidEmulator> {

    private static final int ZIP_MAGIC = 0x504b0304;
    private static final int DEX_MAGIC = 0x6465780a;
    private static final int SDK = 36;

    public static ArtApp open(File file) {
        return builder(file).open();
    }

    public static ArtApp open(String path) {
        return open(new File(path));
    }

    public static Builder builder(File file) {
        return new Builder(file);
    }

    public static final class Builder extends AndroidAppBuilder<Builder> {

        private File system;

        private Builder(File file) {
            super(file);
        }

        /**
         * @param system see {@link SystemImage#getFiles(File)}, for a package that is on this host already
         */
        public Builder setSystem(File system) {
            this.system = system;
            return this;
        }

        public ArtApp open() {
            int magic = readHeader(Integer.BYTES).getInt(0);
            if (magic != ZIP_MAGIC && magic != DEX_MAGIC) {
                throw new IllegalArgumentException("Neither an APK, nor a JAR or a DEX file: " + file + " begins with 0x" + Integer.toHexString(magic));
            }
            Apk apk = magic == ZIP_MAGIC ? ApkFactory.createApk(file) : null;
            String packageName = apk == null ? null : apk.getPackageName();
            SystemResolver resolver = new SystemResolver(SDK, system == null ? SystemImage.ANDROID_16.getFiles() : SystemImage.getFiles(system));
            AndroidEmulator emulator = createEmulator(packageName == null ? file.getName() : packageName, packageName != null, true, resolver);
            return packageName == null ? createForClasses(emulator, resolver) : createForPackage(emulator, resolver, apk);
        }

        private ArtApp createForClasses(AndroidEmulator emulator, SystemResolver resolver) {
            String path = "/data/local/tmp/" + file.getName();
            emulator.getSyscallHandler().addIOResolver((_emulator, pathname, oflags) -> pathname.equals(path) ? FileResult.fallback(new SimpleFileIO(oflags, file, path)) : null);
            return new ArtApp(emulator, resolver, new InstalledPackage(null, Collections.singletonList(path), "", SDK));
        }

        private static ArtApp createForPackage(AndroidEmulator emulator, SystemResolver resolver, Apk apk) {
            VM vm = emulator.createDalvikVM(apk.getFile()); // only for the files of the app, where the guest has them
            emulator.getFileSystem().mkdir(InstalledPackage.STORAGE + "/Android/data", 0771);
            return new ArtApp(emulator, resolver, new InstalledPackage(apk.getPackageName(), vm.getApkPaths(), vm.getLibraryDirectory(), apk.getTargetSdkVersion()));
        }

    }

    private final SystemResolver system;
    private final InstalledPackage app;

    private ArtApp(AndroidEmulator emulator, SystemResolver system, InstalledPackage app) {
        super(emulator);
        this.system = system;
        this.app = app;
        SystemPropertyHook hook = new SystemPropertyHook(emulator);
        hook.setPropertyProvider(name -> {
            String value = propertyProvider == null ? null : propertyProvider.getProperty(name);
            return value == null && name.equals("servicemanager.ready") ? "true" : value; // native code waits for that before it asks for a service
        });
        emulator.getMemory().addHookListener(hook);
    }

    private SystemPropertyProvider propertyProvider;

    /**
     * For system properties that the app reads: one that the provider gives null for keeps the value that the system comes with. To be
     * set before the runtime starts, whose classes read some of them once.
     */
    public void setPropertyProvider(SystemPropertyProvider provider) {
        this.propertyProvider = provider;
    }

    private final SystemServices services = new SystemServices();
    private ArtRuntime runtime;
    private boolean started;

    private ArtRuntime getRuntime() {
        if (runtime == null) {
            if (started) {
                throw new IllegalStateException("The runtime has not started, the first failure tells why");
            }
            started = true;
            runtime = new ArtRuntime(emulator, system, app, services::call);
            setModule(runtime.getLibrary());
        }
        return runtime;
    }

    /**
     * Starts the runtime, which the first use of a class does as well.
     *
     * @return its library
     */
    @Override
    public Module load() {
        return getRuntime().getLibrary();
    }

    /**
     * @param name such as <code>com/example/Sign</code>
     * @throws ArtException when there is no such class
     */
    public ArtClass findClass(String name) {
        return getRuntime().findClass(name);
    }

    /**
     * Calls a static method, see {@link ArtObject#call}.
     *
     * @param className such as <code>com/example/Sign</code>
     */
    public <V> V callStatic(String className, String method, Object... args) {
        return findClass(className).callStatic(method, args);
    }

    /**
     * Lets code of the host run instead of a method, see {@link ArtClass#replace}.
     *
     * @param className such as <code>com/example/Sign</code>
     */
    public void replace(String className, String method, Function<ArtCall, Object> code) {
        findClass(className).replace(method, code);
    }

    private AppProcess process;

    private AppProcess getProcess() {
        if (process == null) {
            if (app.name == null) {
                throw new UnsupportedOperationException("Only an APK has a Context");
            }
            process = new AppProcess(emulator, getRuntime(), services, system.getConfiguration(), app);
        }
        return process;
    }

    /**
     * Starts the process of the app as the system does, but runs none of its code for that. The backend of KVM cannot do this, see
     * {@link ArtClass#replace}.
     *
     * @return an <code>android.app.Application</code> without the class that the manifest names, or what {@link #getApplication()} has
     * given already
     */
    public ArtObject getContext() {
        return getProcess().getContext();
    }

    /**
     * As {@link #getContext()}, but with the class that the manifest names: its constructor and <code>attachBaseContext</code> run.
     * Android starts the content providers then, see {@link #startProviders}, and calls <code>onCreate()V</code> of it.
     */
    public ArtObject getApplication() {
        return getProcess().getApplication();
    }

    /**
     * Starts content providers of the app, whose <code>onCreate</code> is where many libraries initialize themselves. One that has
     * started already does not start again, so after an exception this goes on with the rest. A provider that is not started here
     * starts when the app uses it.
     *
     * @param classNames which ones, in this order; without any all of the main process, in the order of Android
     */
    public void startProviders(String... classNames) {
        getProcess().startProviders(classNames);
    }

    /**
     * Loads a module for Xposed, which changes methods of the app and of the system. To be called before {@link #getApplication()}, as
     * the module comes before the code of the app:
     * <pre>
     * app.loadXposedModule(new File("module.apk"));
     * app.getApplication();
     * </pre>
     * The module has the API of XposedBridge 90, but cannot replace resources. It hooks a method for the calls of the host too. What
     * <code>initZygote</code> and <code>handleLoadPackage</code> throw ends this, where Xposed only logs it. As on a device, what a
     * hook throws is logged, and the method goes on without it. The backend of KVM cannot do this, see {@link ArtClass#replace}.
     */
    public void loadXposedModule(File file) {
        byte[] classNames = ApkFactory.createApk(file).openAsset("xposed_init");
        if (classNames == null) {
            throw new UnsupportedOperationException("No module for the API of XposedBridge, as it has no assets/xposed_init: " + file);
        }
        getProcess().loadXposedModule(emulator.getDalvikVM().install(file), Arrays.stream(new String(classNames, StandardCharsets.UTF_8).split("\n"))
                .map(String::trim).filter(line -> !line.isEmpty() && !line.startsWith("#")).toArray(String[]::new));
    }

    /**
     * Runs what the app posted to its main thread, such as with a <code>Handler</code> or as the result of an <code>AsyncTask</code>.
     * Other threads run meanwhile. An exception that a message throws ends this, the messages after it are for the next call.
     *
     * @param timeout how long to wait for more of them, 0 for only those that are due
     */
    public void runMessages(long timeout, TimeUnit unit) {
        getProcess().runMessages(unit.toMillis(timeout));
    }

    /**
     * Answers what the app asks a service of the system, which is another process on a device. A call that nobody answers is logged and
     * throws in the guest, with an {@link UnsupportedOperationException} that has the interface and the method as the cause:
     * <pre>
     * app.answer("android/content/pm/IPackageManager", "getInstallerPackageName(Ljava/lang/String;)Ljava/lang/String;", call -&gt; "com.android.vending");
     * </pre>
     *
     * @param interfaceName by which the classes of Android ask the service
     * @param code          returns a value as for an argument of {@link ArtObject#call}
     */
    public void answer(String interfaceName, String method, Function<ArtCall, Object> code) {
        services.answer(interfaceName, method, code);
    }

    /**
     * Sets what <code>android.provider.Settings</code> tells. Without this no setting has a value, so an app gets null, or the value
     * that it gives for that:
     * <pre>
     * app.setSetting("secure", "android_id", "3f1c0a5e7b2d4968");
     * </pre>
     *
     * @param table <code>secure</code>, <code>system</code> or <code>global</code>, as the class within Settings
     */
    public void setSetting(String table, String name, String value) {
        services.setSetting(table, name, value);
    }

    /**
     * See {@link ArtClass#implement}.
     *
     * @param interfaceName such as <code>com/example/Callback</code>
     */
    public ArtObject implement(String interfaceName, Function<ArtCall, Object> code) {
        return findClass(interfaceName).implement(code);
    }

    /**
     * Loads a library of the app as its own code does with System.loadLibrary.
     *
     * @param name without lib and .so
     * @throws ArtException when there is no such library
     */
    public Module loadLibrary(String name) {
        return setModule(getRuntime().loadLibrary(name));
    }

    /**
     * Runs the main method of a class.
     *
     * @param args the name of the class, and the arguments for it
     */
    @Override
    protected int runMain(String... args) {
        callStatic(args[0], "main([Ljava/lang/String;)V", (Object) Arrays.copyOfRange(args, 1, args.length));
        return 0;
    }

    @Override
    protected FridaGadget getFridaGadget() {
        return FridaGadget.ANDROID_ARM64;
    }

    /**
     * <code>Java.perform</code> waits for the application of the process, so that is there before a script: without the class of the
     * app, whose methods a script can still replace before {@link #getApplication()}. Without an APK there is none, and the script
     * gets the class loader here.
     * <p>
     * In place of a method Frida has a copy of its structure. It is told where that has the class of the method when the garbage
     * collector moves classes, by a hook of <code>Thread::RunFlipFunction</code>, which the compiler has put into its callers in this
     * runtime. So the collector would fail once it finds a copy on the stack of a thread. What it runs for each thread is hooked instead.
     */
    @Override
    protected String prepareFrida() {
        String loader;
        if (app.name == null) {
            load();
            loader = "java.performNow(() => { java.classFactory.loader = java.cast(java.use(\"android.app.ApplicationLoaders\").getDefault().mLoaders.value.valueAt(0), " +
                    "java.use(\"java.lang.ClassLoader\")); }); ";
        } else {
            getContext();
            loader = "";
        }
        return "{ const { get } = Object.getOwnPropertyDescriptor(globalThis, \"Java\"); " + // which loads what Frida has for Java
                "Object.defineProperty(globalThis, \"Java\", { get() { const java = get(), { find } = java.api; " +
                "java.api.find = function (name) { return find.call(this, name === \"_ZN3art6Thread15RunFlipFunctionEPS0_\" ? " +
                "\"_ZN3art2gc9collector11MarkCompact17ThreadFlipVisitor3RunEPNS_6ThreadE\" : name); }; " +
                loader +
                "Object.defineProperty(globalThis, \"Java\", { value: java }); return java; } }); } ";
    }

    @Override
    protected String toSymbolName(String function) {
        return function;
    }

}
