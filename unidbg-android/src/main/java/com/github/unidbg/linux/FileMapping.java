package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.memory.MappedFile;
import com.github.unidbg.unix.file.SharedFile;

/**
 * A file that the guest has mapped, and may have closed since.
 */
final class FileMapping implements MappedFile {

    private final Emulator<AndroidFileIO> emulator;
    private final AndroidFileIO file;
    private final Inode inode; // null for a device

    FileMapping(Emulator<AndroidFileIO> emulator, AndroidFileIO file) {
        this.emulator = emulator;
        this.file = file;
        this.inode = file.getInode(emulator);
    }

    @Override
    public String getPath() {
        return file.getMappedPath(emulator);
    }

    @Override
    public long getDevice() {
        return inode == null ? 0 : inode.getDevice();
    }

    @Override
    public boolean isInMemory() {
        return file instanceof SharedFile && ((SharedFile) file).isInMemory();
    }

    @Override
    public long getNumber() {
        return inode == null ? 0 : inode.getNumber();
    }

    /**
     * @return whether it is the same descriptor, for which the kernel joins mappings, and not only the same file
     */
    @Override
    public boolean equals(Object o) {
        return o instanceof FileMapping && ((FileMapping) o).file == file;
    }

    @Override
    public int hashCode() {
        return System.identityHashCode(file);
    }

}
