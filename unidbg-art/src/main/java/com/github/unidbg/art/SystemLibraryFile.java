package com.github.unidbg.art;

import com.github.unidbg.Emulator;
import com.github.unidbg.Utils;
import com.github.unidbg.spi.LibraryFile;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;

/**
 * A library of the system, with the path that it has on a device.
 */
final class SystemLibraryFile implements LibraryFile {

    private final File file;
    private final String path;

    SystemLibraryFile(File file, String path) {
        this.file = file;
        this.path = path;
    }

    @Override
    public String getName() {
        return file.getName();
    }

    @Override
    public String getMapRegionName() {
        return path;
    }

    @Override
    public String getPath() {
        return path;
    }

    /**
     * Whatever a library of the system needs, the resolver of the loader finds.
     */
    @Override
    public LibraryFile resolveLibrary(Emulator<?> emulator, String soName) {
        return null;
    }

    @Override
    public ByteBuffer mapBuffer() throws IOException {
        return Utils.mapBuffer(file);
    }

    @Override
    public long getFileSize() {
        return file.length();
    }

}
