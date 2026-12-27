package com.github.unidbg.ios;

import com.github.unidbg.AbstractApp;
import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.AppBuilder;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.firmware.Firmware;
import com.github.unidbg.ios.ipa.IpaLoader;
import com.github.unidbg.ios.ipa.IpaLoader64;
import com.github.unidbg.ios.ipa.LoadedIpa;
import com.github.unidbg.ios.objc.ObjC;
import com.github.unidbg.ios.struct.objc.ObjcObject;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.spi.LibraryFile;
import com.github.unidbg.unix.UnixSyscallHandler;
import org.apache.commons.io.FileUtils;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.function.Consumer;

/**
 * An IPA, a library or a program with 64-bit code, ready to run:
 * <pre>
 * try (DarwinApp app = DarwinApp.open("Foo.ipa")) {
 *     app.load();
 *     String sign = app.callObjc("FooSigner", "signWithString:", "text");
 * }
 * </pre>
 * Opening it runs nothing yet. What the target is to find goes in front of loading it: the version of iOS, files, hooks.
 */
public final class DarwinApp extends AbstractApp<DarwinFileIO, Emulator<DarwinFileIO>> {

    private static final int ZIP_MAGIC = 0x504b0304;
    private static final String HOME = "/var/mobile";

    /**
     * An emulator with the defaults of {@link Builder}.
     *
     * @param file an IPA or a Mach-O file
     */
    public static DarwinApp open(File file) {
        return builder(file).open();
    }

    public static DarwinApp open(String path) {
        return open(new File(path));
    }

    public static Builder builder(File file) {
        return new Builder(file);
    }

    /**
     * The process has the path of the executable of the IPA or the name of the Mach-O file. The root directory, in
     * <code>~/.unidbg/rootfs</code>, has the bundle identifier or the name of the file. The home directory is that of the app, for
     * a Mach-O file <code>/var/mobile</code>.
     */
    public static final class Builder extends AppBuilder<DarwinFileIO, Builder> {

        private final List<String> envs = new ArrayList<>();

        private Builder(File file) {
            super(file);
        }

        /**
         * @param env such as "NAME=value"
         */
        public Builder addEnv(String env) {
            envs.add(env);
            return this;
        }

        /**
         * @see DarwinEmulatorBuilder#setFirmware(Firmware)
         */
        public Builder setFirmware(Firmware firmware) {
            return addEnv(DarwinARM64Emulator.FIRMWARE_ENV + firmware.getFiles());
        }

        /**
         * @see DarwinEmulatorBuilder#setFirmware(File)
         */
        public Builder setFirmware(File file) {
            return addEnv(DarwinARM64Emulator.FIRMWARE_ENV + Firmware.getFiles(file));
        }

        public DarwinApp open() {
            return readHeader(4).getInt() == ZIP_MAGIC ? openIpa() : openFile();
        }

        private DarwinApp openIpa() {
            if (processName != null) {
                throw new IllegalArgumentException("The process name of an app is the path of its executable, not " + processName);
            }
            IpaLoader loader = new IpaLoader64(file, rootDir) {
                @Override
                protected Emulator<DarwinFileIO> createEmulator(File rootDir, boolean is64Bit) throws IOException {
                    return Builder.this.createEmulator(executableBundlePath, rootDir, getEnvs(rootDir));
                }
            };
            return new DarwinApp(file, loader.createEmulator(), loader);
        }

        private DarwinApp openFile() {
            if (processName == null) {
                processName = file.getName();
            }
            if (rootDir == null) {
                rootDir = AbstractEmulator.getRootDir(file.getName());
            }
            try {
                FileUtils.forceMkdir(new File(rootDir, HOME));
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
            List<String> defaults = new ArrayList<>();
            BaseLoader.addEnv(defaults);
            defaults.add("CFFIXED_USER_HOME=" + HOME);
            Emulator<DarwinFileIO> emulator = createEmulator(processName, rootDir, defaults.toArray(new String[0]));
            emulator.getMemory().setLibraryResolver(new DarwinResolver());
            return new DarwinApp(file, emulator, null);
        }

        /**
         * @param defaults the environment, in which what was added here goes first
         */
        private Emulator<DarwinFileIO> createEmulator(String processName, File rootDir, String... defaults) {
            List<String> envs = new ArrayList<>(this.envs);
            Collections.addAll(envs, defaults);
            return new DarwinARM64Emulator(processName, rootDir, backendFactories, envs.toArray(new String[0])) {
                @Override
                protected UnixSyscallHandler<DarwinFileIO> createSyscallHandler(SvcMemory svcMemory) {
                    return syscallHandlerFactory == null ? super.createSyscallHandler(svcMemory) : syscallHandlerFactory.apply(svcMemory);
                }
            };
        }

    }

    private final File file;
    private final IpaLoader ipaLoader; // null for a Mach-O file

    private DarwinApp(File file, Emulator<DarwinFileIO> emulator, IpaLoader ipaLoader) {
        super(emulator);
        this.file = file;
        this.ipaLoader = ipaLoader;
        emulator.getSyscallHandler().setEnableThreadDispatcher(true);
        ((DarwinSyscallHandler) emulator.getSyscallHandler()).setExitEndsCall(true);
    }

    /**
     * The Objective-C runtime, when the target is loaded.
     */
    public ObjC getObjC() {
        return ObjC.getInstance(emulator);
    }

    /**
     * @see MachOLoader#setSystemVersion(String)
     */
    public void setSystemVersion(String systemVersion) {
        ((MachOLoader) emulator.getMemory()).setSystemVersion(systemVersion);
    }

    private Module module; // the opened file, or the executable of the IPA
    private LoadedIpa ipa;

    @Override
    public Module load() {
        return module == null ? load(null) : module;
    }

    /**
     * @param mapped gets the target when it is mapped and bound, and none of its +load methods and initializers has run yet: to
     *               hook what they call
     */
    public Module load(Consumer<MachOModule> mapped) {
        if (module != null) {
            throw new IllegalStateException(file + " is loaded already");
        }
        if (ipaLoader == null) {
            module = loadFile(mapped);
        } else {
            ipa = ipaLoader.loadInto(emulator, mapped);
            module = ipa.getExecutable();
        }
        return setModule(module);
    }

    private Module loadFile(Consumer<MachOModule> mapped) {
        MachOLoader loader = (MachOLoader) emulator.getMemory();
        LibraryFile libraryFile = new MachOLibraryFile(file);
        loader.setLoader(new FileLoader(libraryFile.getPath()));
        Module module = loader.load(libraryFile);
        if (mapped != null) {
            mapped.accept((MachOModule) module);
        }
        loader.onExecutableLoaded(libraryFile.getPath());
        return module;
    }

    /**
     * Has the initializers of the file wait for {@link MachOLoader#onExecutableLoaded}, as those of an app.
     */
    private static final class FileLoader implements Loader {

        private final String path;

        FileLoader(String path) {
            this.path = path;
        }

        @Override
        public boolean isPayloadModule(String path) {
            return path.equals(this.path);
        }

        @Override
        public boolean isApp() {
            return false;
        }

    }

    /**
     * What the UIDevice of the app tells and whether {@link #run} calls its delegate.
     *
     * @return null for a Mach-O file, and for an IPA that is not loaded yet
     */
    public LoadedIpa getIpa() {
        return ipa;
    }

    /**
     * That of an app calls the UIApplicationMain of unidbg, which returns, or the one of the firmware, see {@link LoadedIpa#callEntry}.
     */
    @Override
    protected int runMain(String... args) {
        load();
        if (ipa == null) {
            return module.callEntry(emulator, args);
        }
        if (args.length > 0) {
            throw new IllegalArgumentException("An app gets no arguments: " + String.join(" ", args));
        }
        return ipa.callEntry();
    }

    @Override
    protected String toSymbolName(String function) {
        return "_" + function;
    }

    /**
     * Calls a class method, see {@link ObjcObject#invoke}.
     */
    public <V> V callObjc(String className, String selector, Object... args) {
        return getObjC().getClass(className).invoke(selector, args);
    }

}
