package com.github.unidbg.art;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.file.ByteArrayFileIO;
import com.github.unidbg.linux.file.DirectoryFileIO;
import com.github.unidbg.linux.file.SimpleFileIO;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.spi.LibraryFile;
import com.github.unidbg.unix.UnixEmulator;
import org.apache.commons.io.IOUtils;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * The libraries and files of a {@link SystemImage}, which the guest cannot change.
 */
final class SystemResolver extends AndroidResolver {

    /**
     * Where the libraries are that the runtime needs by their names, before those of the other modules. On a device each module has a
     * namespace of its own, and here a library that several of them have is there once: the first one.
     */
    private static final String[] FIRST_DIRECTORIES = {
            "/apex/com.android.art/lib64/",
            "/apex/com.android.conscrypt/lib64/",
            "/apex/com.android.i18n/lib64/",
            "/apex/com.android.runtime/lib64/bionic/",
            "/system/lib64/",
    };

    private static final String MODULE_LIBRARIES = "/linkerconfig/apex.libraries.config.txt";
    private static final String COMPILED_CLASSES = "/data/dalvik-cache/arm64"; // that of no app of this system

    private final File directory;
    private final SystemConfiguration configuration;
    private final Set<String> libraryDirectories = new LinkedHashSet<>(Arrays.asList(FIRST_DIRECTORIES));

    SystemResolver(int sdk, File directory) {
        super(sdk);
        this.directory = directory;
        this.configuration = new SystemConfiguration(directory);
        for (String module : configuration.getModules()) {
            libraryDirectories.add("/apex/" + module + "/lib64/");
        }
    }

    String getBootClassPath() {
        return configuration.getBootClassPath();
    }

    private File getFile(String path) {
        return new File(directory, path.substring(1));
    }

    LibraryFile getLibrary(String path) {
        return new SystemLibraryFile(getFile(path), path);
    }

    private static final String PHONE_DIRECTORY = "/vendor/etc/permissions", PHONE = "phone.xml"; // tells what the phone has

    static byte[] readResource(String name) {
        try (InputStream resource = SystemResolver.class.getResourceAsStream(name)) {
            return IOUtils.toByteArray(Objects.requireNonNull(resource));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static final String COMMAND_LINE = "/proc/self/cmdline";

    private boolean runtimeLoads;

    /**
     * Loads the library with the runtime, which looks for the garbage collector in the arguments of the process then. The compiled code
     * of the system is for CMC, which a device takes when its kernel has userfaultfd. When it is asked for and there is none, as here,
     * all threads wait while it moves objects.
     */
    Module loadRuntime(Memory memory, String path) {
        runtimeLoads = true;
        try {
            return memory.load(getLibrary(path), true);
        } finally {
            runtimeLoads = false;
        }
    }

    @Override
    public LibraryFile resolveLibrary(Emulator<?> emulator, String libraryName) {
        for (String each : libraryDirectories) {
            if (getFile(each + libraryName).exists()) {
                return getLibrary(each + libraryName);
            }
        }
        return null;
    }

    @Override
    public FileResult<AndroidFileIO> resolve(Emulator<AndroidFileIO> emulator, String path, int oflags) {
        if (path.startsWith("/system/") || path.startsWith("/apex/")) {
            File file = getFile(path);
            if (file.exists()) {
                if ((oflags & IOConstants.O_ACCMODE) != IOConstants.O_RDONLY) {
                    return FileResult.failed(UnixEmulator.EROFS);
                }
                return FileResult.fallback(file.isDirectory() ? new DirectoryFileIO(oflags, path, file) : new SimpleFileIO(oflags, file, path));
            }
        }
        if (runtimeLoads && path.equals(COMMAND_LINE)) {
            return FileResult.success(new ByteArrayFileIO(oflags, path, "app_process64\0-Xgc:CMC\0".getBytes(StandardCharsets.UTF_8)));
        }
        if (path.equals(MODULE_LIBRARIES)) {
            return FileResult.fallback(new ByteArrayFileIO(oflags, path, configuration.getModuleLibraries()));
        }
        if (path.equals(COMPILED_CLASSES)) {
            return FileResult.fallback(new DirectoryFileIO(oflags, path));
        }
        if (path.equals(PHONE_DIRECTORY)) {
            return FileResult.fallback(new DirectoryFileIO(oflags, path, new DirectoryFileIO.DirectoryEntry(true, PHONE)));
        }
        if (path.equals(PHONE_DIRECTORY + "/" + PHONE)) {
            return FileResult.fallback(new ByteArrayFileIO(oflags, path, readResource(PHONE)));
        }
        if (path.equals(BinderDriver.PATH)) {
            return FileResult.success(new BinderDriver(oflags));
        }
        return super.resolve(emulator, path, oflags);
    }

}
