package com.github.unidbg.art;

import com.github.unidbg.AbstractApp;
import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.android.AndroidAppBuilder;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.apk.Apk;
import com.github.unidbg.linux.android.dvm.apk.ApkFactory;
import com.github.unidbg.linux.file.SimpleFileIO;

import java.io.File;
import java.util.Arrays;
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
            return new ArtApp(emulator, resolver, path, "", SDK);
        }

        private static ArtApp createForPackage(AndroidEmulator emulator, SystemResolver resolver, Apk apk) {
            VM vm = emulator.createDalvikVM(apk.getFile()); // only for the files of the app, where the guest has them
            return new ArtApp(emulator, resolver, String.join(":", vm.getApkPaths()), vm.getLibraryDirectory(), apk.getTargetSdkVersion());
        }

    }

    private final SystemResolver system;
    private final String classPath;
    private final String libraries;
    private final int targetSdk;

    private ArtApp(AndroidEmulator emulator, SystemResolver system, String classPath, String libraries, int targetSdk) {
        super(emulator);
        this.system = system;
        this.classPath = classPath;
        this.libraries = libraries;
        this.targetSdk = targetSdk;
    }

    private ArtRuntime runtime;
    private boolean started;

    private ArtRuntime getRuntime() {
        if (runtime == null) {
            if (started) {
                throw new IllegalStateException("The runtime has not started, the first failure tells why");
            }
            started = true;
            runtime = new ArtRuntime(emulator, system, classPath, libraries, targetSdk);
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
    protected String toSymbolName(String function) {
        return function;
    }

}
