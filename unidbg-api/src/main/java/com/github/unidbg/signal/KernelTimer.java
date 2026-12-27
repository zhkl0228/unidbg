package com.github.unidbg.signal;

import java.util.function.LongSupplier;

/**
 * A timer as those of Linux: one with an interval stops when it expires, and goes on from there once the guest has seen
 * that, which gives how many more times have passed meanwhile.
 */
public class KernelTimer {

    private final LongSupplier clock;
    private long intervalNanos;
    private long expiryNanos; // of the clock
    private boolean running;
    private boolean expired; // and has not gone on

    /**
     * @param clock gives nanoseconds, from any point in time
     */
    public KernelTimer(LongSupplier clock) {
        this.clock = clock;
    }

    /**
     * @param nanos how long until it expires the first time, negative when that has passed
     */
    public final void start(long nanos, long intervalNanos) {
        this.expiryNanos = clock.getAsLong() + nanos;
        this.intervalNanos = intervalNanos;
        this.running = true;
        this.expired = false;
    }

    public final void stop(long intervalNanos) {
        this.intervalNanos = intervalNanos;
        this.running = false;
        this.expired = false;
    }

    public final boolean isRunning() {
        return running;
    }

    /**
     * @return whether its time has come, for {@link #expire()}
     */
    public final boolean isDue() {
        return running && clock.getAsLong() - expiryNanos >= 0;
    }

    /**
     * Stops it when its time has come.
     *
     * @return whether it did
     */
    public final boolean expire() {
        if (isDue()) {
            running = false;
            expired = true;
            return true;
        }
        return false;
    }

    /**
     * Goes on with the interval when it has expired, if it has one.
     *
     * @return how many more times have passed meanwhile
     */
    public final long goOn() {
        if (!expired) {
            return 0;
        }
        expired = false;
        if (intervalNanos == 0) {
            return 0;
        }
        long missed = getMissed();
        expiryNanos += (missed + 1) * intervalNanos;
        running = true;
        return missed;
    }

    private long getMissed() {
        return (clock.getAsLong() - expiryNanos) / intervalNanos;
    }

    public final long getIntervalNanos() {
        return intervalNanos;
    }

    /**
     * @return how long until it expires, 0 when it does not
     */
    public final long getRemainingNanos() {
        return running ? Math.max(expiryNanos - clock.getAsLong(), 1) : 0;
    }

    /**
     * @return as {@link #getRemainingNanos()}, but for one that has expired what it would be if it had gone on
     */
    public final long getNextNanos() {
        if (!expired || intervalNanos == 0) {
            return getRemainingNanos();
        }
        return expiryNanos + (getMissed() + 1) * intervalNanos - clock.getAsLong();
    }

}
