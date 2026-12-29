package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.MemoryFile;
import com.github.unidbg.file.OpenFile;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.file.SharedFile;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;

/**
 * Memory that the guest shares by a descriptor: all that map it have the same.
 */
class Ashmem extends DriverFileIO implements SharedFile {

    private static final Logger log = LoggerFactory.getLogger(Ashmem.class);

    private final OpenFile memory;
    private final Inode inode = Inode.createNameless(0777); // of the memory, not of the device

    Ashmem(Emulator<?> emulator, int oflags, String path) {
        super(emulator, oflags, path);
        this.memory = new MemoryFile(path).open();
    }

    @Override
    public Inode getInode(Emulator<?> emulator) {
        return inode;
    }

    @Override
    public OpenFile shareOpenFile() {
        return memory.share();
    }

    @Override
    public boolean isInMemory() {
        return true;
    }

    @Override
    public int checkMapping(boolean write) {
        return 0;
    }

    @Override
    public void close() {
        try {
            memory.close();
        } catch (IOException e) {
            throw new IllegalStateException("close " + this, e);
        }
    }

    private static final int ASHMEM_SET_NAME = 0x41007701;
    private static final int ASHMEM_SET_SIZE_32 = 0x40047703;
    private static final int ASHMEM_SET_SIZE_64 = 0x40087703;

    private String name;
    private int size;

    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        if (request == ASHMEM_SET_NAME) {
            Pointer pointer = UnidbgPointer.pointer(emulator, argp);
            assert pointer != null;
            this.name = pointer.getString(0);
            log.debug("ashmem set name: {}", this.name);
            return 0;
        }
        if (request == ASHMEM_SET_SIZE_32 || request == ASHMEM_SET_SIZE_64) {
            this.size = (int) argp;
            log.debug("ashmem set size: {}", this.size);
            return 0;
        }

        return super.ioctl(emulator, request, argp);
    }

    /**
     * The memory is a file of its own, which never has a name in the file system.
     */
    @Override
    public String getMappedPath(Emulator<AndroidFileIO> emulator) {
        return "/dev/ashmem" + (name == null ? "" : "/" + name) + " (deleted)";
    }

    /**
     * That of a mapping of its own, with MAP_PRIVATE, which has nothing of what is shared.
     */
    @Override
    protected byte[] getMmapData(long addr, long offset, int length) {
        return new byte[0];
    }

    @Override
    public String toString() {
        return "Ashmem{" +
                "name='" + name + '\'' +
                ", size=" + size +
                '}';
    }
}
