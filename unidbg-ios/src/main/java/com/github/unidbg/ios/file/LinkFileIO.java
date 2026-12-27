package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.ios.BaseDarwinFileIO;
import com.github.unidbg.file.ios.DarwinFileSystem;
import com.github.unidbg.file.ios.DarwinInode;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.file.ios.StatStructure;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;

import java.io.File;
import java.nio.charset.StandardCharsets;

/**
 * A symbolic link itself, for the calls that do not follow it. The guest can only have it open with O_SYMLINK.
 */
public class LinkFileIO extends BaseDarwinFileIO {

    private final File file;
    private final String path;
    private final String target;

    private DarwinInode inode;
    private long pos;

    public LinkFileIO(File file, String path, String target) {
        super(IOConstants.O_SYMLINK);

        this.file = file;
        this.path = path;
        this.target = target;
    }

    @Override
    public void onOpen(Emulator<?> emulator) {
        getInode(emulator); // the guest may give the name to another file
    }

    @Override
    public DarwinInode getInode(Emulator<?> emulator) {
        if (inode == null) {
            inode = ((DarwinFileSystem) emulator.getFileSystem()).getLinkInode(file);
        }
        return inode;
    }

    @Override
    protected vtype getType(Emulator<?> emulator) {
        return vtype.VLNK;
    }

    private long getLength() {
        return target.getBytes(StandardCharsets.UTF_8).length;
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        DarwinInode inode = getInode(emulator);
        inode.stat(stat, path, IO.S_IFLNK, inode.getLinks(), getLength());
        return 0;
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        return -UnixEmulator.EPERM;
    }

    @Override
    public int write(byte[] data) {
        return -UnixEmulator.EPERM;
    }

    @Override
    public long lseek(long offset, int whence) {
        long position = getOffset(pos, getLength(), offset, whence);
        if (position >= 0) {
            pos = position;
        }
        return position;
    }

    @Override
    public int ftruncate(long length) {
        return -UnixEmulator.EINVAL;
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
