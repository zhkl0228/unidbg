package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.linux.BaseAndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.linux.signal.Signals;
import com.github.unidbg.signal.SignalOps;
import com.github.unidbg.thread.Task;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;

import java.util.function.Supplier;

/**
 * The signals of a set that wait for the thread that reads this or for any. The guest blocks them, so that they wait.
 */
public class SignalFD extends BaseAndroidFileIO {

    private final Emulator<?> emulator;
    private final Supplier<Signals> signals;
    private long mask;

    /**
     * @param signals gives those of the process that uses this
     */
    public SignalFD(Emulator<?> emulator, Supplier<Signals> signals, long mask, int flags) {
        super(IOConstants.O_RDWR | flags);
        this.emulator = emulator;
        this.signals = signals;
        this.mask = mask;
    }

    public void setMask(long mask) {
        this.mask = mask;
    }

    private SignalOps getThread() {
        return emulator.getThreadDispatcher().getSignalOps(emulator.get(Task.TASK_KEY));
    }

    @Override
    public boolean canRead() {
        return (signals.get().getPendingMask(getThread()) & mask) != 0;
    }

    @Override
    public int getPollEvents() {
        return canRead() ? POLLIN : 0;
    }

    @Override
    public long getTotalInput() {
        return signals.get().getTotalPending();
    }

    @Override
    public int getLeastReadSize() {
        return Signals.SIGINFO_SIZE;
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        int size = 0;
        while (size + Signals.SIGINFO_SIZE <= count && canRead()) {
            byte[] info = signals.get().toFileInfo(signals.get().take(getThread(), mask));
            buffer.write(size, info, 0, info.length);
            size += info.length;
        }
        if (size > 0) {
            return size;
        }
        if ((oflags & IOConstants.O_NONBLOCK) != 0) {
            return -UnixEmulator.EAGAIN;
        }
        throw new UnsupportedOperationException("The guest waits for a signal of 0x" + Long.toHexString(mask) + ", and no other thread of it runs meanwhile that could send it");
    }

    @Override
    public void close() {
    }

    @Override
    public String toString() {
        return "Signals 0x" + Long.toHexString(mask);
    }

    @Override
    public String getPath() {
        return "anon_inode:[signalfd]";
    }

}
