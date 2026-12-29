package com.github.unidbg.ios;

/**
 * The time of mach_absolute_time, whose ticks are longer than a nanosecond: the counter of a device runs at 24 MHz. Swift
 * takes that for granted.
 */
public final class MachTime {

    /**
     * How many nanoseconds a tick has is the first by the second.
     */
    static final int NUMER = 125, DENOM = 3;

    private MachTime() {
    }

    public static long toTicks(long nanos) {
        return nanos / NUMER * DENOM + nanos % NUMER * DENOM / NUMER;
    }

    public static long toNanos(long ticks) {
        return ticks / DENOM * NUMER + ticks % DENOM * NUMER / DENOM;
    }

    /**
     * @return the time in ticks
     */
    static long now() {
        return toTicks(System.nanoTime());
    }

}
