package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;

import java.util.Objects;
import java.util.concurrent.ThreadLocalRandom;

public class RandomFileIO extends DriverFileIO {

    public RandomFileIO(Emulator<?> emulator, String path) {
        super(emulator, IOConstants.O_RDONLY, path);
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        int total = 0;
        byte[] buf = new byte[Math.min(0x1000, count)];
        randBytes(buf);
        Pointer pointer = buffer;
        while (total < count) {
            int read = Math.min(buf.length, count - total);
            pointer.write(0, buf, 0, read);
            total += read;
            pointer = pointer.share(read);
        }
        return total;
    }

    private static final long RNDGETENTCNT = 0x80045200L;

    /**
     * The entropy that current kernels tell of, in bits.
     */
    private static final int ENTROPY_COUNT = 256;

    /**
     * The getentropy of Android 6.0 takes the file for the device only when it answers this, as arc4random needs it.
     */
    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        if (request == RNDGETENTCNT) {
            Objects.requireNonNull(UnidbgPointer.pointer(emulator, argp)).setInt(0, ENTROPY_COUNT);
            return 0;
        }
        return super.ioctl(emulator, request, argp);
    }

    protected void randBytes(byte[] bytes) {
        ThreadLocalRandom.current().nextBytes(bytes);
    }
}
