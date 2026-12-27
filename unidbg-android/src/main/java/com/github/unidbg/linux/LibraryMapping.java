package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.file.linux.LinuxFileSystem;
import com.github.unidbg.memory.MappedFile;
import com.github.unidbg.spi.LibraryFile;

/**
 * The file that a library is in, which stat finds by the path that /proc/self/maps has.
 */
final class LibraryMapping implements MappedFile {

    private final Emulator<AndroidFileIO> emulator;
    private final LibraryFile file;

    private Inode inode;

    LibraryMapping(Emulator<AndroidFileIO> emulator, LibraryFile file) {
        this.emulator = emulator;
        this.file = file;
        this.inode = file instanceof GuestLibraryFile ? ((GuestLibraryFile) file).getInode() : null;
    }

    @Override
    public String getPath() {
        return file.getMapRegionName();
    }

    private Inode getInode() {
        if (inode == null) {
            FileResult<AndroidFileIO> result = ((AndroidSyscallHandler) emulator.getSyscallHandler()).lookup(emulator, getPath());
            if (result.isSuccess()) {
                inode = result.io.getInode(emulator);
                result.io.close();
            }
            if (inode == null) {
                inode = ((LinuxFileSystem) emulator.getFileSystem()).getInode(getPath());
            }
        }
        return inode;
    }

    @Override
    public long getDevice() {
        return getInode().getDevice();
    }

    @Override
    public long getNumber() {
        return getInode().getNumber();
    }

}
