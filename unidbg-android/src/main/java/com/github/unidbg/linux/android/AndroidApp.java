package com.github.unidbg.linux.android;

import com.github.unidbg.AbstractApp;
import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.AppBuilder;
import com.github.unidbg.Module;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.linux.android.dvm.AbstractJni;
import com.github.unidbg.linux.android.dvm.DalvikModule;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.Jni;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.apk.Apk;
import com.github.unidbg.linux.android.dvm.apk.ApkFactory;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.unix.UnixSyscallHandler;
import com.github.unidbg.virtualmodule.android.AndroidModule;
import com.github.unidbg.virtualmodule.android.JniGraphics;

import java.io.File;
import java.nio.ByteBuffer;
import java.util.Collections;
import java.util.List;

/**
 * An APK, a library or a program, ready to run:
 * <pre>
 * try (AndroidApp app = AndroidApp.open("app.apk")) {
 *     app.setJni(this);
 *     app.loadLibrary("foo");
 *     String sign = app.callJni("com/example/Native", "sign(Ljava/lang/String;)Ljava/lang/String;", "text");
 * }
 * </pre>
 * Opening it runs nothing yet. What the target is to find goes in front of loading it: the JNI, files, properties, hooks.
 */
public final class AndroidApp extends AbstractApp<AndroidFileIO, AndroidEmulator> {

    private static final int ZIP_MAGIC = 0x504b0304;
    private static final int ELF_MAGIC = 0x7f454c46;
    private static final int EI_CLASS = 4;
    private static final int ELFCLASS64 = 2;

    /**
     * An emulator with the defaults of {@link Builder}.
     *
     * @param file an APK, the directory with what was in one, or an ELF file
     */
    public static AndroidApp open(File file) {
        return builder(file).open();
    }

    public static AndroidApp open(String path) {
        return open(new File(path));
    }

    public static Builder builder(File file) {
        return new Builder(file);
    }

    /**
     * The process has the package name of the APK or the name of the ELF file, and so has the root directory, in
     * <code>~/.unidbg/rootfs</code>.
     */
    public static final class Builder extends AppBuilder<AndroidFileIO, Builder> {

        /**
         * The apps that come after those of the system get numbers like this one: it is u0_a100.
         */
        private static final int APP_UID = 10100;

        private Integer sdk;
        private Boolean is64Bit;
        private Integer uid;

        private Builder(File file) {
            super(file);
        }

        /**
         * The API level of the system libraries, see {@link AndroidResolver}: by default the latest that there are, 36 for 64-bit
         * code and 23 for 32-bit code.
         */
        public Builder setSdk(int sdk) {
            this.sdk = sdk;
            return this;
        }

        /**
         * By default an ELF file tells it, and of an APK the 64-bit libraries are taken when it has any.
         */
        public Builder set64Bit(boolean is64Bit) {
            this.is64Bit = is64Bit;
            return this;
        }

        /**
         * The user that the process is: by default an app for an APK, and root for an ELF file. From 10000 on it is an app, see
         * {@link AndroidSyscallHandler#setUser}.
         */
        public Builder setUid(int uid) {
            this.uid = uid;
            return this;
        }

        public AndroidApp open() {
            ByteBuffer header = file.isDirectory() ? null : readHeader(EI_CLASS + 1);
            boolean isApk = header == null || isZip(header);
            Apk apk = isApk ? ApkFactory.createApk(file) : null;
            String name = isApk ? apk.getPackageName() : file.getName();
            if (processName == null) {
                processName = name;
            }
            if (rootDir == null) {
                rootDir = AbstractEmulator.getRootDir(name);
            }
            if (is64Bit == null) {
                is64Bit = isApk ? hasLibraries64(apk) : header.get(EI_CLASS) == ELFCLASS64;
            }
            if (sdk == null) {
                sdk = is64Bit ? 36 : 23;
            }
            AndroidEmulator emulator = is64Bit ? createEmulator64() : createEmulator32();
            emulator.getMemory().setLibraryResolver(new AndroidResolver(sdk));
            emulator.getSyscallHandler().setEnableThreadDispatcher(true);
            if (uid == null) {
                uid = isApk ? APP_UID : 0;
            }
            ((AndroidSyscallHandler) emulator.getSyscallHandler()).setUser(emulator, uid);
            if (isApk) { // what the system does before the app starts
                emulator.getFileSystem().mkdir("/data/user/0/" + name, sdk < 28 ? 0751 : 0700);
            }
            VM vm = emulator.createDalvikVM(isApk ? file : null);
            new AndroidModule(emulator, vm).register(emulator.getMemory());
            new JniGraphics(emulator, vm).register(emulator.getMemory());
            AndroidApp app = new AndroidApp(file, emulator, vm);
            app.setJni(new AbstractJni() {
            });
            return app;
        }

        private boolean isZip(ByteBuffer header) {
            int magic = header.getInt(0);
            if (magic != ZIP_MAGIC && magic != ELF_MAGIC) {
                throw new IllegalArgumentException("Neither an APK nor an ELF file: " + file + " begins with 0x" + Integer.toHexString(magic));
            }
            return magic == ZIP_MAGIC;
        }

        /**
         * The libraries can be in a split, next to an APK that has none itself.
         */
        private static boolean hasLibraries64(Apk apk) {
            List<Apk> apks = hasDirectory(apk, "lib") ? Collections.singletonList(apk) : ApkFactory.findSplits(apk);
            if (apks.stream().anyMatch(split -> hasDirectory(split, "lib/arm64-v8a"))) {
                return true;
            }
            if (apks.stream().anyMatch(split -> hasDirectory(split, "lib/armeabi-v7a") || hasDirectory(split, "lib/armeabi"))) {
                return false;
            }
            throw new IllegalArgumentException(apk + " has no libraries for ARM, nor has a split of it: call set64Bit for one from elsewhere");
        }

        private static boolean hasDirectory(Apk apk, String path) {
            return !apk.list(path).isEmpty();
        }

        private AndroidEmulator createEmulator64() {
            return new AndroidARM64Emulator(processName, rootDir, backendFactories) {
                @Override
                protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svcMemory) {
                    return syscallHandlerFactory == null ? super.createSyscallHandler(svcMemory) : syscallHandlerFactory.apply(svcMemory);
                }
            };
        }

        private AndroidEmulator createEmulator32() {
            return new AndroidARMEmulator(processName, rootDir, backendFactories) {
                @Override
                protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svcMemory) {
                    return syscallHandlerFactory == null ? super.createSyscallHandler(svcMemory) : syscallHandlerFactory.apply(svcMemory);
                }
            };
        }

    }

    private final File file;
    private final VM vm;

    private AndroidApp(File file, AndroidEmulator emulator, VM vm) {
        super(emulator);
        this.file = file;
        this.vm = vm;
    }

    public VM getVM() {
        return vm;
    }

    /**
     * What answers the calls of the target to Java, an {@link AbstractJni} by default. It needs one of its own only for the
     * classes of the app, and for what tells of the phone.
     */
    public void setJni(Jni jni) {
        vm.setJni(jni);
    }

    /**
     * Logs the JNI calls and the files that the target opens.
     */
    @Override
    public void setVerbose(boolean verbose) {
        super.setVerbose(verbose);
        vm.setVerbose(verbose);
    }

    /**
     * For system properties that the target reads: one that the provider gives null for keeps the value that the libraries come with.
     */
    public void setPropertyProvider(SystemPropertyProvider provider) {
        SystemPropertyHook hook = new SystemPropertyHook(emulator);
        hook.setPropertyProvider(provider);
        emulator.getMemory().addHookListener(hook);
    }

    /**
     * As <code>System.loadLibrary</code> of Java: a library of the APK or of a split of it, whose JNI_OnLoad is called.
     *
     * @param name "foo" for libfoo.so
     */
    public Module loadLibrary(String name) {
        return callOnLoad(vm.loadLibrary(name, true));
    }

    /**
     * As <code>System.load</code> of Java, for a library from elsewhere.
     */
    public Module loadLibrary(File file) {
        return callOnLoad(vm.loadLibrary(file, true));
    }

    private Module callOnLoad(DalvikModule module) {
        module.callJNI_OnLoad(emulator);
        return setModule(module.getModule());
    }

    private Module opened;

    @Override
    public Module load() {
        if (opened == null) {
            opened = loadLibrary(file);
        }
        return opened;
    }

    @Override
    protected int runMain(String... args) {
        return load().callEntry(emulator, args);
    }

    @Override
    protected String toSymbolName(String function) {
        return function;
    }

    /**
     * Calls a static native method, see {@link DvmObject#callJni}.
     *
     * @param className such as <code>com/example/Native</code>
     */
    public <V> V callJni(String className, String method, Object... args) {
        return vm.resolveClass(className).callJni(method, args);
    }

}
