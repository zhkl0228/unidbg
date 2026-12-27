package com.github.unidbg.ios.ipa;

import com.dd.plist.NSDictionary;
import com.dd.plist.PropertyListFormatException;
import com.dd.plist.PropertyListParser;
import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.BaseLoader;
import com.github.unidbg.ios.DarwinARM64Emulator;
import com.github.unidbg.ios.DarwinARMEmulator;
import com.github.unidbg.ios.DarwinSyscallHandler;
import com.github.unidbg.ios.MachOLoader;
import com.github.unidbg.ios.MachOModule;
import com.github.unidbg.spi.SyscallHandler;
import org.apache.commons.io.FileUtils;
import org.apache.commons.io.IOUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xml.sax.SAXException;

import javax.xml.parsers.ParserConfigurationException;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

public abstract class IpaLoader extends BaseLoader {

    private static final Logger log = LoggerFactory.getLogger(IpaLoader.class);

    @SuppressWarnings("unused")
    public final LoadedIpa load(String... loads) {
        return load(null, loads);
    }

    public LoadedIpa load(EmulatorConfigurator configurator, String... loads) {
        Emulator<DarwinFileIO> emulator = prepareEmulator(configurator);
        return loadInto(emulator, configurator == null ? null : executable -> configurator.onExecutableLoaded(emulator, executable), loads);
    }

    /**
     * Makes the emulator for the app, which {@link #loadInto} then loads: the two steps of {@link #load}.
     */
    public final Emulator<DarwinFileIO> createEmulator() {
        return prepareEmulator(null);
    }

    protected final File ipa;
    protected final File rootDir;
    private final boolean is64Bit;

    private final String appDir;
    private final String executable;
    private final String bundleVersion;
    private final String bundleIdentifier;

    protected final String executableBundlePath;

    IpaLoader(Class<?> callingClass, File rootDir, boolean is64Bit) {
        this(new File(callingClass.getProtectionDomain().getCodeSource().getLocation().getPath()), rootDir, is64Bit);
    }

    /**
     * @param rootDir null for the one that belongs to the bundle identifier
     */
    IpaLoader(File ipa, File rootDir, boolean is64Bit) {
        this.ipa = ipa;
        this.is64Bit = is64Bit;

        try {
            this.appDir = parseApp(ipa);

            byte[] data = loadZip(ipa, appDir + "Info.plist");
            if (data == null) {
                throw new IllegalStateException("Find Info.plist failed");
            }
            NSDictionary info = (NSDictionary) PropertyListParser.parse(data);
            this.executable = parseExecutable(info);
            this.bundleVersion = parseVersion(info);
            this.bundleIdentifier = parseCFBundleIdentifier(info);
        } catch (IOException | PropertyListFormatException | ParseException | ParserConfigurationException |
                 SAXException e) {
            throw new IllegalStateException("load " + ipa.getAbsolutePath() + " failed", e);
        }
        this.rootDir = rootDir == null ? AbstractEmulator.getRootDir(bundleIdentifier) : rootDir;
        this.executableBundlePath = generateExecutableBundlePath();
    }

    private String generateRandomSeed() {
        return appDir + bundleIdentifier + "_" + bundleVersion;
    }

    public static final String PAYLOAD_PREFIX = "Payload";

    private String generateExecutableBundlePath() {
        UUID uuid = UUID.nameUUIDFromBytes((generateRandomSeed() + "_Application").getBytes(StandardCharsets.UTF_8));
        return appDir.replace(PAYLOAD_PREFIX, APP_DIR + uuid.toString().toUpperCase()) + executable;
    }

    protected void config(final Emulator<DarwinFileIO> emulator, File ipa, String executableBundlePath, File rootDir) throws IOException {
        File executable = new File(executableBundlePath);
        SyscallHandler<DarwinFileIO> syscallHandler = emulator.getSyscallHandler();
        File appDir = executable.getParentFile();
        syscallHandler.addIOResolver(new IpaResolver(appDir.getPath(), ipa));
        FileUtils.forceMkdir(new File(rootDir, appDir.getParentFile().getPath()));
        emulator.getMemory().addHookListener(new SymbolResolver(emulator));

        ((DarwinSyscallHandler) syscallHandler).setExecutableBundlePath(executableBundlePath);
    }

    protected Emulator<DarwinFileIO> createEmulator(File rootDir, boolean is64Bit) throws IOException {
        if (is64Bit) {
            return new DarwinARM64Emulator(executableBundlePath, rootDir, backendFactories, getEnvs(rootDir)) {
            };
        } else {
            return new DarwinARMEmulator(executableBundlePath, rootDir, backendFactories, getEnvs(rootDir)) {
            };
        }
    }

    private Emulator<DarwinFileIO> prepareEmulator(EmulatorConfigurator configurator) {
        File rootDir = new File(this.rootDir, bundleVersion);
        try {
            Emulator<DarwinFileIO> emulator = createEmulator(rootDir, is64Bit);
            emulator.getSyscallHandler().setVerbose(log.isDebugEnabled());
            if (configurator != null) {
                configurator.configure(emulator, executableBundlePath, rootDir, bundleIdentifier);
            }
            config(emulator, ipa, executableBundlePath, rootDir);
            emulator.getMemory().setLibraryResolver(createLibraryResolver());
            return emulator;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    protected String[] getEnvs(File rootDir) throws IOException {
        List<String> list = new ArrayList<>();
        list.add("OBJC_PRINT_EXCEPTION_THROW=YES"); // log backtrace of every objc_exception_throw()
        addEnv(list);
        UUID uuid = UUID.nameUUIDFromBytes((generateRandomSeed() + "_Documents").getBytes(StandardCharsets.UTF_8));
        String homeDir = "/var/mobile/Containers/Data/Application/" + uuid.toString().toUpperCase();
        list.add("CFFIXED_USER_HOME=" + homeDir);
        FileUtils.forceMkdir(new File(rootDir, homeDir));
        return list.toArray(new String[0]);
    }

    /**
     * @param emulator that of {@link #createEmulator()}
     * @param mapped   gets the executable when it is mapped and bound, and none of its +load methods and initializers has run yet;
     *                 can be null
     * @param loads    the names of the libraries of the app to load, all that it needs when there are none
     */
    public final LoadedIpa loadInto(Emulator<DarwinFileIO> emulator, Consumer<MachOModule> mapped, String... loads) {
        String bundleAppDir = new File(executableBundlePath).getParentFile().getParentFile().getPath();
        MachOLoader loader = (MachOLoader) emulator.getMemory();
        loader.setLoader(this);
        Module module;
        try {
            module = loader.load(new IpaLibraryFile(appDir, ipa, executable, bundleAppDir, loads), forceCallInit);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        if (mapped != null) {
            mapped.accept((MachOModule) module);
        }
        loader.onExecutableLoaded(executable);
        return new LoadedIpa(emulator, module, bundleIdentifier, bundleVersion);
    }

    private static String parseApp(File ipa) throws IOException {
        try (JarFile file = new JarFile(ipa)) {
            Enumeration<JarEntry> enumeration = file.entries();
            while (enumeration.hasMoreElements()) {
                String name = enumeration.nextElement().getName();
                int end = name.indexOf(".app/");
                if (name.startsWith(PAYLOAD_PREFIX + "/") && end != -1) {
                    return name.substring(0, end + ".app/".length());
                }
            }
        }
        throw new IllegalStateException("There is no app in " + ipa);
    }

    static byte[] loadZip(File file, String path) throws IOException {
        try (JarFile jarFile = new JarFile(file)) {
            JarEntry entry = jarFile.getJarEntry(path);
            if (entry != null) {
                try (InputStream inputStream = jarFile.getInputStream(entry)) {
                    return IOUtils.toByteArray(inputStream);
                }
            }
        }
        return null;
    }

    @Override
    public final boolean isPayloadModule(String path) {
        return path.startsWith(APP_DIR);
    }
}
