package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Utils;
import com.github.unidbg.spi.LibraryFile;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;

public class MachOLibraryFile implements LibraryFile {

    /** Where the guest sees the files that were opened outside its root directory. */
    static final String DIRECTORY = "/vendor/lib/";

    protected final File file;

    protected MachOLibraryFile(File file) {
        this.file = file;
    }

    @Override
    public long getFileSize() {
        return file.length();
    }

    @Override
    public String getName() {
        return file.getName();
    }

    @Override
    public String getMapRegionName() {
        return getPath();
    }

    @Override
    public LibraryFile resolveLibrary(Emulator<?> emulator, String soName) {
        File file = new File(this.file.getParentFile(), soName.replace("@loader_path/", ""));
        return file.canRead() ? new MachOLibraryFile(file) : null;
    }

    @Override
    public ByteBuffer mapBuffer() throws IOException {
        return Utils.mapBuffer(file);
    }

    @Override
    public String getPath() {
        return DIRECTORY + file.getName();
    }

}
