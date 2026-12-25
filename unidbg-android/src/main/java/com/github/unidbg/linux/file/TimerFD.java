package com.github.unidbg.linux.file;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.linux.BaseAndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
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
    private long intervalNanos;
    private long expiryNanos; // of System.nanoTime
    private boolean running;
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
        this.expiryNanos = System.nanoTime() + nanos;
        this.intervalNanos = intervalNanos;
        this.running = true;
        this.expirations = 0;
    }

    public void stop(long intervalNanos) {
        this.intervalNanos = intervalNanos;
        this.running = false;
        this.expirations = 0;
    }

    private void expire() {
        if (running && System.nanoTime() - expiryNanos >= 0) {
            running = false;
            expirations++;
            totalStops++;
        }
    }

    /**
     * Goes on with the interval, and counts the times that passed meanwhile.
     */
    private void goOn() {
        expire();
        if (!running && expirations > 0 && intervalNanos > 0) {
            long missed = (System.nanoTime() - expiryNanos) / intervalNanos;
            expirations += missed;
            expiryNanos += (missed + 1) * intervalNanos;
            running = true;
        }
    }

    public long getIntervalNanos() {
        return intervalNanos;
    }

    /**
     * @return how long until it expires, 0 when it does not
     */
    public long getRemainingNanos() {
        goOn();
        return running ? Math.max(expiryNanos - System.nanoTime(), 1) : 0;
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

    /**
     * Waits in Java, when the caller has not already waited.
     */
    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        if (count < COUNT_SIZE) {
            return -UnixEmulator.EINVAL;
        }
        while (!canRead()) {
            if ((oflags & IOConstants.O_NONBLOCK) != 0) {
                return -UnixEmulator.EAGAIN;
            }
            if (!running) {
                throw new UnsupportedOperationException("The guest reads a timer that is not set, and no other thread of it runs meanwhile that could set it");
            }
            try {
                TimeUnit.NANOSECONDS.sleep(expiryNanos - System.nanoTime());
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
