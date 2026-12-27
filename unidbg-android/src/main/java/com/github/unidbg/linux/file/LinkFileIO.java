package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.linux.BaseAndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.file.linux.LinuxFileSystem;
import com.github.unidbg.file.linux.StatStructure;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;

import java.io.File;
import java.nio.charset.StandardCharsets;

/**
 * A symbolic link itself, for the calls that do not follow it. The guest can only have it open with O_PATH.
 */
public class LinkFileIO extends BaseAndroidFileIO {

    private final File file;
    private final String path;
    private final String target;

    public LinkFileIO(File file, String path, String target) {
        super(IOConstants.O_PATH);

        this.file = file;
        this.path = path;
        this.target = target;
    }

    @Override
    public Inode getInode(Emulator<?> emulator) {
        return ((LinuxFileSystem) emulator.getFileSystem()).getLinkInode(file);
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        Inode inode = getInode(emulator);
        inode.stat(stat, IO.S_IFLNK, inode.getLinks(), target.getBytes(StandardCharsets.UTF_8).length);
        return 0;
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        return -UnixEmulator.EBADF;
    }

    @Override
    public void close() {
    }

    @Override
    public String getPath() {
        return path;
    }

    @Override
    public String toString() {
        return path + " -> " + target;
    }

}
