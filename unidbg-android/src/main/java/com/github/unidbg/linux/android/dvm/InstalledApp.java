package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.linux.android.dvm.apk.Apk;
import com.github.unidbg.linux.android.dvm.apk.ApkFactory;
import com.github.unidbg.linux.file.ByteArrayFileIO;
import com.github.unidbg.linux.file.DirectoryFileIO;
import com.github.unidbg.linux.file.DirectoryFileIO.DirectoryEntry;
import com.github.unidbg.linux.file.SimpleFileIO;
import com.github.unidbg.spi.LibraryFile;
import com.github.unidbg.unix.UnixEmulator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

/**
 * The files of an app where the system has installed it: its APKs, and the libraries that it takes out of them. What a
 * resolver of the harness or the root directory has comes first.
 */
public final class InstalledApp implements IOResolver<AndroidFileIO> {

    private static final String APPS = "/data/app/";

    private static final Logger log = LoggerFactory.getLogger(InstalledApp.class);

    private final Apk apk; // null for a VM without one
    private final boolean is64Bit;
    private final String libraries; // below the directory of the app

    InstalledApp(Apk apk, boolean is64Bit) {
        this.apk = apk;
        this.is64Bit = is64Bit;
        this.libraries = "/lib/" + (is64Bit ? "arm64" : "arm");
    }

    private String getPackageName() {
        return apk == null ? null : apk.getPackageName();
    }

    private String getDirectory() {
        String packageName = getPackageName();
        return packageName == null ? "/data/app" : APPS + packageName + "-1";
    }

    String getBasePath() {
        return getDirectory() + "/" + BASE;
    }

    /**
     * @return where the guest finds the APKs, that of the app itself first
     */
    public List<String> getApkPaths() {
        return getFiles().keySet().stream().map(name -> getDirectory() + "/" + name).collect(Collectors.toList());
    }

    /**
     * @return where the guest finds the libraries
     */
    public String getLibraryDirectory() {
        return getDirectory() + libraries;
    }

    @Override
    public FileResult<AndroidFileIO> resolve(Emulator<AndroidFileIO> emulator, String path, int oflags) {
        if (!path.startsWith(APPS) || getPackageName() == null || !(path + "/").startsWith(getDirectory() + "/")) {
            return null;
        }
        AndroidFileIO file = open(path, oflags);
        if (file == null) {
            return null;
        }
        return (oflags & IOConstants.O_ACCMODE) == IOConstants.O_RDONLY ? FileResult.fallback(file) : FileResult.failed(UnixEmulator.EACCES);
    }

    private AndroidFileIO open(String path, int oflags) {
        String name = path.substring(getDirectory().length());
        if (name.endsWith("/")) {
            name = name.substring(0, name.length() - 1);
        }
        if (name.isEmpty()) {
            List<DirectoryEntry> entries = createEntries(getFiles().keySet());
            entries.add(new DirectoryEntry(false, "lib"));
            return new DirectoryFileIO(oflags, path, entries.toArray(new DirectoryEntry[0]));
        }
        if (name.equals("/lib")) {
            return new DirectoryFileIO(oflags, path, new DirectoryEntry(false, libraries.substring("/lib/".length())));
        }
        if (name.equals(libraries)) {
            return new DirectoryFileIO(oflags, path, createEntries(getLibraries()).toArray(new DirectoryEntry[0]));
        }
        if (name.startsWith(libraries + "/")) {
            LibraryFile library = findLibrary(name.substring(libraries.length() + 1));
            return library == null ? null : new ByteArrayFileIO(oflags, path, readLibrary(library));
        }
        File file = getFiles().get(name.substring(1));
        return file == null ? null : new SimpleFileIO(oflags, file, path);
    }

    private static List<DirectoryEntry> createEntries(Set<String> files) {
        List<DirectoryEntry> entries = new ArrayList<>();
        for (String file : files) {
            entries.add(new DirectoryEntry(true, file));
        }
        return entries;
    }

    private static byte[] readLibrary(LibraryFile library) {
        try {
            ByteBuffer buffer = library.mapBuffer();
            byte[] content = new byte[buffer.remaining()];
            buffer.get(content);
            return content;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static final String BASE = "base.apk";

    private Map<String, File> files;

    /**
     * @return the APKs on the host by the names that they have when they are installed. There are none of an app whose
     * content is in a directory
     */
    private Map<String, File> getFiles() {
        if (files == null) {
            files = new LinkedHashMap<>();
            for (Apk apk : getApks()) {
                String splitName = apk.getSplitName();
                if (apk.getFile().isFile()) {
                    files.putIfAbsent(splitName == null ? BASE : "split_" + splitName + ".apk", apk.getFile());
                }
            }
        }
        return files;
    }

    private Set<String> getLibraries() {
        Set<String> names = new TreeSet<>();
        for (Apk apk : getApks()) {
            for (String directory : getLibraryDirectories()) {
                names.addAll(apk.list(directory));
            }
        }
        return names;
    }

    /**
     * @return where an APK has libraries for this process, the best ones first
     */
    private String[] getLibraryDirectories() {
        return is64Bit ? new String[]{"lib/arm64-v8a"} : new String[]{"lib/armeabi-v7a", "lib/armeabi"};
    }

    byte[] loadLibraryData(Apk apk, String soName) {
        for (String directory : getLibraryDirectories()) {
            byte[] data = apk.getFileData(directory + "/" + soName);
            if (data != null) {
                log.debug("resolve {} library: {}", directory, soName);
                return data;
            }
        }
        return null;
    }

    /**
     * @return null when no APK has it
     */
    LibraryFile findLibrary(String soName) {
        LibraryFile library = findLibrary(apk, soName);
        if (library != null) {
            return library;
        }
        File config = new File(apk.getParentFile(), is64Bit ? "config.arm64_v8a.apk" : "config.armeabi_v7a.apk");
        if (config.canRead()) {
            library = findLibrary(ApkFactory.createApk(config), soName);
        }
        for (Iterator<Apk> iterator = getSplits().iterator(); library == null && iterator.hasNext(); ) {
            library = findLibrary(iterator.next(), soName);
        }
        return library;
    }

    private ApkLibraryFile findLibrary(Apk apk, String soName) {
        byte[] data = loadLibraryData(apk, soName);
        return data == null ? null : new ApkLibraryFile(this, apk, soName, data);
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
    List<Apk> getApks() {
        List<Apk> apks = new ArrayList<>();
        apks.add(apk);
        apks.addAll(getSplits());
        return apks;
    }

}
