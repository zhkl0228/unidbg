package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.DarwinVolume;
import com.github.unidbg.memory.MappedFile;

import java.util.concurrent.atomic.AtomicLong;

/**
 * What memory with MAP_SHARED is of: a file, or an object of the kernel that has no name.
 */
final class SharedMapping implements MappedFile {

    private static final AtomicLong LAST_OBJECT = new AtomicLong();

    private final String path;
    private final int device;
    private final long number;

    private SharedMapping(String path, int device, long number) {
        this.path = path;
        this.device = device;
        this.number = number;
    }

    static SharedMapping ofFile(Emulator<?> emulator, DarwinFileIO file) {
        return new SharedMapping(file.getPath(), DarwinVolume.of(file.getPath()).getDevice(), file.getInode(emulator).getNumber());
    }

    /**
     * @return another one each time, for anonymous memory
     */
    static SharedMapping ofMemory() {
        return new SharedMapping("anonymous", 0, LAST_OBJECT.incrementAndGet());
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
