package com.github.unidbg.ios;

import com.dd.plist.NSDictionary;
import com.dd.plist.PropertyListParser;
import com.github.unidbg.Emulator;
import com.github.unidbg.LibraryResolver;
import com.github.unidbg.ModuleListener;
import com.github.unidbg.Module;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.file.ByteArrayFileIO;
import com.github.unidbg.ios.file.DirectoryFileIO;
import com.github.unidbg.ios.file.SimpleFileIO;
import com.github.unidbg.ios.iokit.Registry;
import com.github.unidbg.ios.ipa.IpaLoader;
import com.github.unidbg.ios.patch.LibDispatchPatcher;
import com.github.unidbg.ios.patch.LibObjcPatcher;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.spi.LibraryFile;
import com.github.unidbg.utils.ResourceUtils;
import org.apache.commons.io.FilenameUtils;
import org.apache.commons.io.IOUtils;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.JarURLConnection;
import java.net.MalformedURLException;
import java.net.URL;
import java.net.URLConnection;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

public class DarwinResolver implements LibraryResolver, IOResolver<DarwinFileIO> {

    private static final String LIB_VERSION = "7.1";
    /** Newer libraries that take the place of those of iOS 7.1: the Objective-C runtime of iOS 15.4 and what Swift needs. */
    private static final String OVERRIDE_VERSION = "override";

    private final String version;

    private final List<String> excludeLibs = new ArrayList<>();

    public DarwinResolver(String... excludeLibs) {
        this(LIB_VERSION, excludeLibs);
    }

    private DarwinResolver(String version, String... excludeLibs) {
        this.version = version;

        Collections.addAll(this.excludeLibs, excludeLibs);
    }

    private static final String FRAMEWORK = ".framework", VERSIONS = FRAMEWORK + "/Versions/";

    /**
     * @param path such as /System/Library/Frameworks/Foundation.framework/Versions/C/Foundation, which programs of macOS need
     * @return the one that iOS has, whose frameworks are without versions
     */
    static String removeVersion(String path) {
        int versions = path.startsWith("/System/Library/") ? path.indexOf(VERSIONS) : -1;
        return versions == -1 ? path : path.substring(0, versions) + FRAMEWORK + path.substring(path.lastIndexOf('/'));
    }

    @Override
    public LibraryFile resolveLibrary(Emulator<?> emulator, String libraryName) {
        if (libraryName.contains("@") || !((MachOLoader) emulator.getMemory()).hasBundledLibraries()) { // the loader has those of a firmware
            return null;
        }
        if (libraryName.startsWith(IpaLoader.APP_DIR)) {
            return null;
        }

        libraryName = FilenameUtils.normalize(libraryName, true);
        if (!excludeLibs.isEmpty() && excludeLibs.contains(FilenameUtils.getName(libraryName))) {
            return null;
        }

        libraryName = removeVersion(libraryName);
        String name = libraryName.replace('+', 'p');
        URL url = null;
        if (emulator.is64Bit()) { // these have no code for armv7
            url = getClass().getResource("/ios/" + OVERRIDE_VERSION + name);
        }
        if (url == null) {
            url = getClass().getResource("/ios/" + version + name);
        }
        return url == null ? null : new URLibraryFile(url, libraryName, this);
    }

    @Override
    public FileResult<DarwinFileIO> resolve(Emulator<DarwinFileIO> emulator, String path, int oflags) {
        if (path.endsWith("/Library/Preferences/.GlobalPreferences.plist")) {
            if (_GlobalPreferences == null) {
                Locale locale = Locale.getDefault();
                String region = locale.getCountry().isEmpty() ? "US" : locale.getCountry(); // a device always has one
                Map<String, Object> map = new HashMap<>();
                map.put("AppleICUForce24HourTime", true);
                map.put("AppleLanguages", new String[] { getPreferredLanguage(locale, region, ((MachOLoader) emulator.getMemory()).getSystemVersion()) });
                map.put("AppleLocale", locale.getLanguage() + "_" + region);
                map.put("NSFileCoordinatorDoesNothing", true); // there is no filecoordinationd that could grant an access
                NSDictionary root = (NSDictionary) NSDictionary.fromJavaObject(map);
                ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
                try {
                    PropertyListParser.saveAsBinary(root, outputStream);
                } catch (IOException e) {
                    throw new IllegalStateException("save .GlobalPreferences.plist failed", e);
                }
                _GlobalPreferences = outputStream.toByteArray();
            }
            return FileResult.<DarwinFileIO>success(new ByteArrayFileIO(oflags, path, _GlobalPreferences));
        }

        if (((MachOLoader) emulator.getMemory()).isHostSystem()) {
            DarwinFileIO io = createHostFileIO(emulator.getProcessName(), path, oflags);
            if (io == null) {
                io = createLoadedFileIO(emulator, path, oflags);
            }
            return io == null ? null : FileResult.fallback(io);
        }
        URL url = findResource((MachOLoader) emulator.getMemory(), path);
        if (path.endsWith(SYSTEM_VERSION) && url != null) {
            String build = ((DarwinSyscallHandler) emulator.getSyscallHandler()).getBuildVersion();
            return FileResult.fallback(createPlist(url, path, oflags, "ProductVersion", ((MachOLoader) emulator.getMemory()).getSystemVersion(), "ProductBuildVersion", build));
        }
        if (path.endsWith("/System/Library/Frameworks/CFNetwork.framework/Info.plist") && url != null) {
            SystemRelease release = SystemRelease.of(((MachOLoader) emulator.getMemory()).getSystemVersion());
            return FileResult.fallback(createPlist(url, path, oflags, "CFBundleVersion", release.cfNetwork)); // which the User-Agent has
        }
        if (url != null) {
            return FileResult.fallback(createFileIO(url, path, oflags));
        }

        DarwinFileIO loaded = createLoadedFileIO(emulator, path, oflags);
        return loaded == null ? null : FileResult.fallback(loaded);
    }

    /**
     * The guest gets a copy of what the file has, so nothing of it can change the file.
     *
     * @param program its app is there for it as a whole
     * @return null for what is neither a part of macOS nor of the app: that is not to be seen
     */
    private static DarwinFileIO createHostFileIO(String program, String path, int oflags) {
        String app = HostSystem.getApp(program);
        File file = app != null && (path + "/").startsWith(app + "/") ? new File(path) : HostSystem.findFile(path);
        return file == null || !file.exists() ? null : copyFile(file, path, oflags);
    }

    /**
     * @return a directory, or a copy of what the file has
     */
    static DarwinFileIO copyFile(File file, String path, int oflags) {
        if (file.isDirectory()) {
            return new DirectoryFileIO(oflags, path, file);
        }
        try {
            return new ByteArrayFileIO(oflags, path, Files.readAllBytes(file.toPath()));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    static final String SYSTEM_VERSION = "/System/Library/CoreServices/SystemVersion.plist";

    /**
     * What a device has written itself is not in its firmware, so that is the one from here, as what its kernel tells of it is.
     *
     */
    private URL findResource(MachOLoader loader, String path) {
        if (!loader.hasBundledLibraries()) {
            File file = loader.findFirmwareFile(path);
            if (file.exists()) {
                try {
                    return file.toURI().toURL();
                } catch (MalformedURLException e) {
                    throw new IllegalStateException(file.getPath(), e);
                }
            }
            if ((path.startsWith("/System/") || path.startsWith("/usr/")) && !Registry.isPlane(path)) {
                return null;
            }
        }
        return getClass().getResource(FilenameUtils.normalize("/ios/" + version + "/" + path, true));
    }

    /**
     * A library that the harness loaded is there for the guest too, with the folders that it is in: the bundle of a class is the
     * folder of its library.
     */
    private static DarwinFileIO createLoadedFileIO(Emulator<DarwinFileIO> emulator, String path, int oflags) {
        String folder = path.endsWith("/") ? path : path + "/";
        Map<String, DirectoryFileIO.DirectoryEntry> entries = new TreeMap<>();
        for (Module module : emulator.getMemory().getLoadedModules()) {
            LibraryFile libraryFile = module.getLibraryFile();
            if (libraryFile == null) {
                continue; // made in Java
            }
            String modulePath = module.getPath();
            if (modulePath.equals(path) && !(libraryFile instanceof SharedCacheImage)) { // a device has no file of those either
                return new ByteArrayFileIO(oflags, path, readLibraryFile(libraryFile));
            }
            if (modulePath.startsWith(folder)) {
                String name = modulePath.substring(folder.length());
                int slash = name.indexOf('/');
                String entry = slash == -1 ? name : name.substring(0, slash);
                entries.put(entry, new DirectoryFileIO.DirectoryEntry(slash == -1, entry));
            }
        }
        return entries.isEmpty() ? null : new DirectoryFileIO(oflags, path, entries.values().toArray(new DirectoryFileIO.DirectoryEntry[0]));
    }

    private static byte[] readLibraryFile(LibraryFile libraryFile) {
        try {
            ByteBuffer buffer = libraryFile.mapBuffer();
            byte[] data = new byte[buffer.remaining()];
            buffer.get(data);
            return data;
        } catch (IOException e) {
            throw new IllegalStateException("read " + libraryFile.getPath(), e);
        }
    }

    /**
     * @return such as "zh-Hans", with the region since iOS 9: "zh-Hans-CN"
     */
    private static String getPreferredLanguage(Locale locale, String region, String systemVersion) {
        String language = locale.getLanguage();
        if ("zh".equals(language)) {
            boolean traditional = "Hant".equals(locale.getScript()) || locale.getScript().isEmpty() && Arrays.asList("TW", "HK", "MO").contains(region);
            language += traditional ? "-Hant" : "-Hans";
        }
        return new SystemVersion(systemVersion).major < 9 ? language : language + "-" + region;
    }

    /**
     * @param changes the keys, each with its new value behind it
     */
    private static DarwinFileIO createPlist(URL url, String path, int oflags, String... changes) {
        try (InputStream inputStream = url.openStream()) {
            NSDictionary root = (NSDictionary) PropertyListParser.parse(inputStream);
            for (int i = 0; i < changes.length; i += 2) {
                root.put(changes[i], changes[i + 1]);
            }
            return new ByteArrayFileIO(oflags, path, root.toXMLPropertyList().getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("read " + url, e);
        }
    }

    private DarwinFileIO createFileIO(URL url, String pathname, int oflags) {
        File file = ResourceUtils.toFile(url);
        if (file != null) {
            return createFileIO(file, pathname, oflags);
        }

        try {
            URLConnection connection = url.openConnection();
            try (InputStream inputStream = connection.getInputStream()) {
                if (connection instanceof JarURLConnection) {
                    JarURLConnection jarURLConnection = (JarURLConnection) connection;
                    JarFile jarFile = jarURLConnection.getJarFile();
                    JarEntry entry = jarURLConnection.getJarEntry();
                    if (entry.isDirectory()) {
                        Enumeration<JarEntry> entryEnumeration = jarFile.entries();
                        List<DirectoryFileIO.DirectoryEntry> list = new ArrayList<>();
                        String dir = entry.getName().endsWith("/") ? entry.getName() : entry.getName() + "/"; // Spring Boot gives it without
                        while (entryEnumeration.hasMoreElements()) {
                            JarEntry check = entryEnumeration.nextElement();
                            if (dir.equals(check.getName())) {
                                continue;
                            }
                            if (check.getName().startsWith(dir)) {
                                boolean isDir = check.isDirectory();
                                String sub = check.getName().substring(dir.length());
                                if (isDir) {
                                    sub = sub.substring(0, sub.length() - 1);
                                }
                                if (!sub.contains("/")) {
                                    list.add(new DirectoryFileIO.DirectoryEntry(!isDir, sub));
                                }
                            }
                        }
                        return new DirectoryFileIO(oflags, pathname, null, list.toArray(new DirectoryFileIO.DirectoryEntry[0]));
                    } else {
                        byte[] data = IOUtils.toByteArray(inputStream);
                        return new ByteArrayFileIO(oflags, pathname, data);
                    }
                } else {
                    throw new IllegalStateException(connection.getClass().getName());
                }
            }
        } catch (Exception e) {
            throw new IllegalStateException(pathname, e);
        }
    }

    private byte[] _GlobalPreferences;

    private DarwinFileIO createFileIO(File file, String pathname, int oflags) {
        if (file.canRead()) {
            return file.isDirectory() ? new DirectoryFileIO(oflags, pathname, file) : new SimpleFileIO(oflags, file, pathname);
        }

        return null;
    }

    private static final ModuleListener DISPATCH_PATCHER = new LibDispatchPatcher(), OBJC_PATCHER = new LibObjcPatcher();

    /**
     * Another resolver may take the place of one, when the loader has the patchers already.
     */
    @Override
    public void onSetToLoader(Emulator<?> emulator) {
        Memory memory = emulator.getMemory();
        if (!((MachOLoader) memory).hasBundledLibraries()) {
            return;
        }
        memory.addModuleListener(DISPATCH_PATCHER);
        if (emulator.is64Bit()) {
            memory.addModuleListener(OBJC_PATCHER);
        }
    }

}
