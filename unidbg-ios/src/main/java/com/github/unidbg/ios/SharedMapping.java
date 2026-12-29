package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.HostPages;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.FileStatus;
import com.github.unidbg.file.ios.DarwinVolume;
import com.github.unidbg.memory.MappedFile;
import unicorn.UnicornConst;

import java.util.concurrent.atomic.AtomicLong;

/**
 * What memory is of: a file, an object of the kernel that has no name, with MAP_SHARED, or pages that are at several addresses.
 */
final class SharedMapping implements MappedFile {

    private static final AtomicLong LAST_OBJECT = new AtomicLong();

    private final String path;
    private final int device;
    private final long number;
    private final DarwinFileIO file; // null when it is of none
    private final HostPages pages; // null when they are at one address only
    private final int maxProtection;

    private SharedMapping(String path, int device, long number, DarwinFileIO file, HostPages pages, int maxProtection) {
        this.path = path;
        this.device = device;
        this.number = number;
        this.file = file;
        this.pages = pages;
        this.maxProtection = maxProtection;
    }

    /**
     * @param writable whether the memory may become writable: not that which is shared with a file that was only opened to read
     */
    static SharedMapping ofFile(Emulator<?> emulator, DarwinFileIO file, boolean writable) {
        return new SharedMapping(file.getPath(), DarwinVolume.of(file.getPath()).getDevice(), file.getInode(emulator).getNumber(), file, null, writable ? UnicornConst.UC_PROT_ALL : UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC);
    }

    /**
     * @return another one each time, for anonymous memory
     */
    static SharedMapping ofMemory() {
        return ofMemory(null);
    }

    static SharedMapping ofMemory(HostPages pages) {
        return new SharedMapping("anonymous", 0, LAST_OBJECT.incrementAndGet(), null, pages, UnicornConst.UC_PROT_ALL);
    }

    int getMaxProtection() {
        return maxProtection;
    }

    HostPages getPages() {
        return pages;
    }

    /**
     * @return null when it is of no file
     */
    FileStatus getStatus(Emulator<?> emulator) {
        return file == null ? null : FileStatus.of(emulator, file);
    }

    @Override
    public String getPath() {
        return path;
    }

    @Override
    public long getDevice() {
        return device;
    }

    @Override
    public long getNumber() {
        return number;
    }

}
