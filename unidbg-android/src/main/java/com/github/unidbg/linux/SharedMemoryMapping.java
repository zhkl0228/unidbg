package com.github.unidbg.linux;

import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.memory.MappedFile;

/**
 * That of anonymous memory which is shared, for which the kernel makes a file.
 */
final class SharedMemoryMapping implements MappedFile {

    private final Inode inode = Inode.createNameless(0777);

    @Override
    public String getPath() {
        return "/dev/zero (deleted)";
    }

    @Override
    public long getDevice() {
        return inode.getDevice();
    }

    @Override
    public long getNumber() {
        return inode.getNumber();
    }

}
