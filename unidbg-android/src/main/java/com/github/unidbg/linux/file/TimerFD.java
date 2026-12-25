package com.github.unidbg.linux.file;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.linux.BaseAndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.linux.signal.KernelTimer;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;

import java.util.concurrent.TimeUnit;

/**
 * A timer that is read as a file, which gives how often it has expired. As on Linux one with an interval stops when it
 * expires, and goes on from there when the guest reads it or asks for its time.
 */
public class TimerFD extends BaseAndroidFileIO {

    private static final int COUNT_SIZE = 8;

    private final int clock;
    private final KernelTimer timer = new KernelTimer(System::nanoTime);
    private long expirations; // since it was read or set
    private long totalStops;

    /**
     * @param clock the clock that the guest made it for
     */
    public TimerFD(int clock, int flags) {
        super(IOConstants.O_RDWR | flags);
        this.clock = clock;
    }

    public int getClock() {
        return clock;
    }

    /**
     * @param nanos how long until it expires the first time, negative when that has passed
     */
    public void start(long nanos, long intervalNanos) {
        timer.start(nanos, intervalNanos);
        this.expirations = 0;
    }

    public void stop(long intervalNanos) {
        timer.stop(intervalNanos);
        this.expirations = 0;
    }

    private void expire() {
        if (timer.expire()) {
            expirations++;
            totalStops++;
        }
    }

    /**
     * Goes on with the interval, and counts the times that passed meanwhile.
     */
    private void goOn() {
        expire();
        expirations += timer.goOn();
    }

    public long getIntervalNanos() {
        return timer.getIntervalNanos();
    }

    /**
     * @return how long until it expires, 0 when it does not
     */
    public long getRemainingNanos() {
        goOn();
        return timer.getRemainingNanos();
    }

    @Override
    public boolean canRead() {
        expire();
        return expirations > 0;
    }

    @Override
    public int getPollEvents() {
        return canRead() ? POLLIN : 0;
    }

    @Override
    public long getTotalInput() {
        expire();
        return totalStops;
    }

    @Override
    public int getLeastReadSize() {
        return COUNT_SIZE;
    }

    /**
     * Waits in Java, when the caller has not already waited.
     */
    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        while (!canRead()) {
            if ((oflags & IOConstants.O_NONBLOCK) != 0) {
                return -UnixEmulator.EAGAIN;
            }
            long nanos = timer.getRemainingNanos();
            if (nanos == 0) {
                throw new UnsupportedOperationException("The guest reads a timer that is not set, and no other thread of it runs meanwhile that could set it");
            }
            try {
                TimeUnit.NANOSECONDS.sleep(nanos);
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        }
        goOn();
        buffer.setLong(0, expirations);
        expirations = 0;
        return COUNT_SIZE;
    }

    @Override
    public void close() {
    }

    @Override
    public String toString() {
        return "Timer of clock " + clock;
    }

    @Override
    public String getPath() {
        return "anon_inode:[timerfd]";
    }

}
