package com.github.unidbg.ios;

import com.github.unidbg.AbstractApp;
import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.AppBuilder;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.frida.FridaGadget;
import com.github.unidbg.ios.firmware.AppImage;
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
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.function.Consumer;

/**
 * An IPA, a library or a program with 64-bit code, or an app of macOS, ready to run:
 * <pre>
 * try (DarwinApp app = DarwinApp.open("Foo.ipa")) {
 *     app.load();
 *     String sign = app.callObjc("FooSigner", "signWithString:", "text");
 * }
 * </pre>
 * Opening it runs nothing yet. What the target is to find goes in front of loading it: the version of iOS, files, hooks.
 */
public final class DarwinApp extends AbstractApp<DarwinFileIO, Emulator<DarwinFileIO>> {

    private static final Logger log = LoggerFactory.getLogger(DarwinApp.class);

    private static final int ZIP_MAGIC = 0x504b0304;
    private static final String HOME = "/var/mobile";

    /**
     * An emulator with the defaults of {@link Builder}.
     *
     * @param file an IPA, a Mach-O file, or an app of macOS: its directory <code>X.app</code>, or the disk image that it comes in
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
     * a Mach-O file <code>/var/mobile</code>. An app of macOS runs with the libraries of the Mac, where {@link #setHostSystem} can
     * have them. Elsewhere it has those of iOS, as any other target, and the guest sees it in <code>/Applications</code>. One in a disk
     * image is unpacked to <code>~/.unidbg/apps</code> once.
     */
    public static final class Builder extends AppBuilder<DarwinFileIO, Builder> {

        private final List<String> envs = new ArrayList<>();
        private Boolean hostSystem; // null when the target decides
        private boolean firmware;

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
            return setFirmwareFiles(firmware.getFiles());
        }

        /**
         * @see DarwinEmulatorBuilder#setFirmware(File)
         */
        public Builder setFirmware(File file) {
            return setFirmwareFiles(Firmware.getFiles(file));
        }

        private Builder setFirmwareFiles(File files) {
            firmware = true;
            return addEnv(DarwinARM64Emulator.FIRMWARE_ENV + files);
        }

        /**
         * The libraries of the macOS that this runs on, from its dyld shared cache, for a program of macOS. The process has the
         * path of the program, and finds the files next to it, and those of the system. What it writes is in the root directory, as
         * always. Every backend can do it. Without macOS 26 or later on Apple silicon the program gets the libraries of iOS.
         */
        public Builder setHostSystem() {
            return setHostSystem(true);
        }

        /**
         * @param hostSystem false for an app of macOS that is to run on a Mac as it does elsewhere, with the libraries of iOS
         * @see #setHostSystem()
         */
        public Builder setHostSystem(boolean hostSystem) {
            this.hostSystem = hostSystem;
            return this;
        }

        public DarwinApp open() {
            if (file.isDirectory()) {
                return openApp(file);
            }
            if (readHeader(4).getInt() == ZIP_MAGIC) {
                return openIpa();
            }
            return AppImage.isImage(file) ? openApp(AppImage.getApp(file)) : openFile(file, hostSystem != null && isHostSystem());
        }

        /**
         * @param app the directory of its bundle, which only macOS has
         */
        private DarwinApp openApp(File app) {
            boolean host = isHostSystem();
            if (!host) {
                log.info("{} runs with the libraries of iOS, which lack much of what macOS has", app);
            }
            return openFile(app, host);
        }

        private boolean isHostSystem() {
            if (hostSystem == null) {
                return !firmware && HostSystem.isUsable();
            }
            if (hostSystem && !HostSystem.isUsable()) {
                log.warn("setHostSystem() needs macOS 26 or later on Apple silicon: {} gets the libraries of iOS", file);
                return false;
            }
            return hostSystem;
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
            return new DarwinApp(null, loader.createEmulator(), loader);
        }

        /**
         * With the libraries of the Mac a program gets the path that it has here, as the bundle of an app is found by it.
         */
        private DarwinApp openFile(File target, boolean hostSystem) {
            LibraryFile libraryFile;
            MacApp app = null;
            if (hostSystem) {
                File program = (target.isDirectory() ? HostSystem.findExecutable(target) : target).toPath().toAbsolutePath().normalize().toFile();
                libraryFile = new HostLibraryFile(program);
                if (processName == null) {
                    processName = program.getPath();
                }
            } else if (target.isDirectory()) {
                app = new MacApp(target);
                libraryFile = app.getProgram();
                if (processName == null) {
                    processName = libraryFile.getPath();
                }
            } else {
                libraryFile = new MachOLibraryFile(target);
                if (processName == null) {
                    processName = target.getName();
                }
            }
            if (rootDir == null) {
                rootDir = AbstractEmulator.getRootDir(target.getName());
            }
            List<String> defaults = new ArrayList<>();
            try {
                File home = new File(rootDir, HOME);
                FileUtils.forceMkdir(home);
                if (target.isDirectory() || hostSystem) {
                    HostSystem.createHome(home);
                }
                if (hostSystem) {
                    defaults.add("HOME=" + HOME);
                    defaults.add(DarwinARM64Emulator.FIRMWARE_ENV + HostSystem.ROOT);
                }
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
            BaseLoader.addEnv(defaults);
            defaults.add("CFFIXED_USER_HOME=" + HOME);
            Emulator<DarwinFileIO> emulator = createEmulator(processName, rootDir, defaults.toArray(new String[0]));
            emulator.getMemory().setLibraryResolver(new DarwinResolver());
            if (app != null) {
                emulator.getSyscallHandler().addIOResolver(app);
            }
            return new DarwinApp(libraryFile, emulator, null);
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

    private final LibraryFile libraryFile; // null for an IPA
    private final IpaLoader ipaLoader; // null for a Mach-O file

    private DarwinApp(LibraryFile libraryFile, Emulator<DarwinFileIO> emulator, IpaLoader ipaLoader) {
        super(emulator);
        this.libraryFile = libraryFile;
        this.ipaLoader = ipaLoader;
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
            throw new IllegalStateException(module.getPath() + " is loaded already");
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
        // The initializers of the file, and of the libraries that come with it, wait for onExecutableLoaded, as those of an app.
        loader.setLoader(path -> loader.isHostSystem() ? HostSystem.findFile(path) == null : path.startsWith(MachOLibraryFile.DIRECTORY) || path.startsWith(MacApp.APPLICATIONS));
        Module module = loader.load(libraryFile);
        if (mapped != null) {
            mapped.accept((MachOModule) module);
        }
        loader.onExecutableLoaded(libraryFile.getPath());
        loader.setLoader(null);
        return module;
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
     * A program can be used further after its main function has returned, so what it gave to atexit is not called. It still writes
     * what it had not written yet.
     */
    @Override
    protected int runMain(String... args) {
        if (module == null && ipaLoader == null) {
            ((MachOLoader) emulator.getMemory()).setProgramArguments(args);
        }
        load();
        if (ipa == null) {
            int status = module.callEntry(emulator, args);
            if (emulator.getFailure() == null) {
                module.findSymbolByName("_fflush", true).call(emulator, (Object) null);
            }
            return status;
        }
        if (args.length > 0) {
            throw new IllegalArgumentException("An app gets no arguments: " + String.join(" ", args));
        }
        return ipa.callEntry();
    }

    @Override
    protected FridaGadget getFridaGadget() {
        return ((MachOLoader) emulator.getMemory()).isHostSystem() ? FridaGadget.MACOS : FridaGadget.IOS;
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
