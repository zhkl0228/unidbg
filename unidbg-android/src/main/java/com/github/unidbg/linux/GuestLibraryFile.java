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
    private final String filePath;
    private final byte[] data;
    private final Inode inode;
    private final long offset;

    /**
     * @param path     that the linker knows the library by, which goes on behind that of the file for one in an APK
     * @param filePath that of the file
     * @param inode    of the file, null when it has none
     * @param offset   of the library in the file
     */
    GuestLibraryFile(String path, String filePath, byte[] data, Inode inode, long offset) {
        this.path = path;
        this.filePath = filePath;
        this.data = data;
        this.inode = inode;
        this.offset = offset;
    }

    /**
     * Another file may have the path of one that was deleted, and a file more than one path.
     */
    boolean isSame(GuestLibraryFile other) {
        return offset == other.offset && inode == other.inode && (inode != null || path.equals(other.path));
    }

    /**
     * @return null when the file has none
     */
    Inode getInode() {
        return inode;
    }

    long getOffset() {
        return offset;
    }

    byte[] getData() {
        return data;
    }

    @Override
    public String getName() {
        return FilenameUtils.getName(path);
    }

    @Override
    public String getMapRegionName() {
        return filePath;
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
