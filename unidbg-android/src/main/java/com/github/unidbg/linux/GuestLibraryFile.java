package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.spi.LibraryFile;
import org.apache.commons.io.FilenameUtils;

import java.nio.ByteBuffer;

/**
 * A library that native code loads from a file of its own.
 */
final class GuestLibraryFile implements LibraryFile {

    private final String path;
    private final byte[] data;
    private final Inode inode;
    private final long offset;

    /**
     * @param inode  of the file, null when it has none
     * @param offset of the library in the file
     */
    GuestLibraryFile(String path, byte[] data, Inode inode, long offset) {
        this.path = path;
        this.data = data;
        this.inode = inode;
        this.offset = offset;
    }

    /**
     * Another file may have the path of one that was deleted, and a file more than one path.
     */
    boolean isSame(String path, Inode inode, long offset) {
        return this.offset == offset && this.inode == inode && (inode != null || this.path.equals(path));
    }

    @Override
    public String getName() {
        return FilenameUtils.getName(path);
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
     * The linker does not look next to a library for what it needs.
     */
    @Override
    public LibraryFile resolveLibrary(Emulator<?> emulator, String soName) {
        return DynamicLinker.findLibraryOfApp(emulator, soName);
    }

    @Override
    public ByteBuffer mapBuffer() {
        return ByteBuffer.wrap(data);
    }

    @Override
    public long getFileSize() {
        return data.length;
    }

}
