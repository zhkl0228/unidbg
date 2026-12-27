package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.file.ios.DatalessFileIO;
import com.github.unidbg.file.ios.StatStructure;
import com.github.unidbg.unix.UnixEmulator;

/**
 * What sem_open gives a descriptor for. Only the calls for semaphores take it, and close.
 */
public final class SemaphoreFileIO extends DatalessFileIO {

    private final NamedSemaphore semaphore;

    /**
     * @param oflags those of sem_open, which mean nothing for the semaphore itself
     */
    public SemaphoreFileIO(int oflags, NamedSemaphore semaphore) {
        super(oflags & IOConstants.O_ACCMODE);
        this.semaphore = semaphore;
    }

    public NamedSemaphore getSemaphore() {
        return semaphore;
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        return -UnixEmulator.EBADF;
    }

    @Override
    public void close() {
    }

    @Override
    public String toString() {
        return semaphore.toString();
    }

}
