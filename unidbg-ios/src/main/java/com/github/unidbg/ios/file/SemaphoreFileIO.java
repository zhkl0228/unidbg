package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.ios.BaseDarwinFileIO;
import com.github.unidbg.file.ios.DarwinInode;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.file.ios.PathLimits;

/**
 * What sem_open gives a descriptor for. Only the calls for semaphores take it, and close.
 */
public final class SemaphoreFileIO extends BaseDarwinFileIO {

    private final NamedSemaphore semaphore;

    public SemaphoreFileIO(NamedSemaphore semaphore) {
        super(IOConstants.O_RDWR);
        this.semaphore = semaphore;
    }

    public NamedSemaphore getSemaphore() {
        return semaphore;
    }

    @Override
    public DarwinInode getInode(Emulator<?> emulator) {
        return null;
    }

    @Override
    public PathLimits getPathLimits() {
        return PathLimits.NONE;
    }

    @Override
    public void close() {
    }

    @Override
    public String toString() {
        return semaphore.toString();
    }

}
