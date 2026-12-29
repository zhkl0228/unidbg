package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.linux.android.dvm.apk.Apk;
import com.github.unidbg.linux.file.ByteArrayFileIO;
import com.github.unidbg.linux.file.DirectoryFileIO;
import com.github.unidbg.linux.file.DirectoryFileIO.DirectoryEntry;
import com.github.unidbg.linux.file.SimpleFileIO;
import com.github.unidbg.spi.LibraryFile;
import com.github.unidbg.unix.UnixEmulator;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

/**
 * The files of the app where the system has installed it: its APKs, and the libraries that it takes out of them. What a
 * resolver of the harness or the root directory has comes first.
 */
final class InstalledApp implements IOResolver<AndroidFileIO> {

    private static final String APPS = "/data/app/";

    /**
     * @param packageName null when it is not known
     */
    static String getDirectory(String packageName) {
        return packageName == null ? "/data/app" : APPS + packageName + "-1";
    }

    private final BaseVM vm;
    private final String libraries; // below the directory of the app

    InstalledApp(BaseVM vm, boolean is64Bit) {
        this.vm = vm;
        this.libraries = "/lib/" + (is64Bit ? "arm64" : "arm");
    }

    private String getDirectory() {
        return getDirectory(vm.getPackageName());
    }

    String getBasePath() {
        return getDirectory() + "/" + BASE;
    }

    /**
     * @return the APKs, that of the app itself first
     */
    List<String> getApkPaths() {
        return getApks().keySet().stream().map(name -> getDirectory() + "/" + name).collect(Collectors.toList());
    }

    String getLibraryDirectory() {
        return getDirectory() + libraries;
    }

    @Override
    public FileResult<AndroidFileIO> resolve(Emulator<AndroidFileIO> emulator, String path, int oflags) {
        if (!path.startsWith(APPS) || vm.getPackageName() == null || !(path + "/").startsWith(getDirectory() + "/")) {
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
            List<DirectoryEntry> entries = createEntries(getApks().keySet());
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
            LibraryFile library = vm.findLibrary(name.substring(libraries.length() + 1));
            return library == null ? null : new ByteArrayFileIO(oflags, path, readLibrary(library));
        }
        File apk = getApks().get(name.substring(1));
        return apk == null ? null : new SimpleFileIO(oflags, apk, path);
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

    private Map<String, File> apks;

    /**
     * @return the APKs on the host by the names that they have when they are installed. There are none of an app whose
     * content is in a directory
     */
    private Map<String, File> getApks() {
        if (apks == null) {
            apks = new LinkedHashMap<>();
            for (Apk apk : vm.getApks()) {
                String splitName = apk.getSplitName();
                if (apk.getFile().isFile()) {
                    apks.putIfAbsent(splitName == null ? BASE : "split_" + splitName + ".apk", apk.getFile());
                }
            }
        }
        return apks;
    }

    private Set<String> getLibraries() {
        Set<String> names = new TreeSet<>();
        for (Apk apk : vm.getApks()) {
            for (String directory : vm.getLibraryDirectories()) {
                names.addAll(apk.list(directory));
            }
        }
        return names;
    }

}
