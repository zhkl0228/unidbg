package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.spi.LibraryFile;

import java.io.IOException;

/**
 * A folder that stands for <code>@rpath</code>, and the image whose load command names it: a <code>@loader_path</code> in it
 * is the folder of that image, also when a library it needs looks there.
 */
class RunPath {

    private static final String RPATH = "@rpath";
    private static final String LOADER_PATH = "@loader_path";

    static boolean isRelativeTo(String libraryPath) {
        return libraryPath.contains(RPATH);
    }

    private final LibraryFile image;
    private final String path;

    RunPath(LibraryFile image, String path) {
        this.image = image;
        this.path = path;
    }

    /**
     * The folder that the image itself is in.
     */
    static RunPath besides(LibraryFile image) {
        return new RunPath(image, LOADER_PATH);
    }

    String expand(String libraryPath) {
        return libraryPath.replace(RPATH, path);
    }

    LibraryFile resolveLibrary(Emulator<?> emulator, String libraryPath) throws IOException {
        return image.resolveLibrary(emulator, expand(libraryPath));
    }

    @Override
    public boolean equals(Object o) {
        if (!(o instanceof RunPath)) {
            return false;
        }
        RunPath that = (RunPath) o;
        return path.equals(that.path) && (image == that.image || !path.startsWith(LOADER_PATH));
    }

    @Override
    public int hashCode() {
        return path.hashCode();
    }

    @Override
    public String toString() {
        return path;
    }

}
