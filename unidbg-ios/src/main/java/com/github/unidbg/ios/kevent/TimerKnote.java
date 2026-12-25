package com.github.unidbg.ios.kevent;

import com.github.unidbg.unix.UnixEmulator;

import java.time.Instant;
import java.util.concurrent.TimeUnit;

/**
 * EVFILT_TIMER
 */
class TimerKnote extends Knote {

    private static final int NOTE_SECONDS = 0x00000001; /* data is seconds */
    private static final int NOTE_USECONDS = 0x00000002; /* data is microseconds */
    private static final int NOTE_NSECONDS = 0x00000004; /* data is nanoseconds */
    private static final int NOTE_ABSOLUTE = 0x00000008; /* absolute timeout */
    private static final int NOTE_LEEWAY = 0x00000010; /* ext[1] holds leeway for power aware timers */
    private static final int NOTE_CRITICAL = 0x00000020; /* system does minimal timer coalescing */
    private static final int NOTE_BACKGROUND = 0x00000040; /* system does maximum timer coalescing */
    private static final int KNOWN_FFLAGS = NOTE_SECONDS | NOTE_USECONDS | NOTE_NSECONDS | NOTE_ABSOLUTE | NOTE_LEEWAY | NOTE_CRITICAL | NOTE_BACKGROUND;

    private long startNanos;
    private long delay; // nanoseconds until it runs out, and then again unless it does so once
    private long told; // how often it ran out, as far as the guest knows

    TimerKnote(KEvent kev) {
        super(kev);
        flags |= EV_CLEAR;
    }

    /**
     * @return null when the guest gives more than one
     */
    private static TimeUnit getUnit(int fflags) {
        switch (fflags & (NOTE_SECONDS | NOTE_USECONDS | NOTE_NSECONDS)) {
            case 0:
                return TimeUnit.MILLISECONDS;
            case NOTE_SECONDS:
                return TimeUnit.SECONDS;
            case NOTE_USECONDS:
                return TimeUnit.MICROSECONDS;
            case NOTE_NSECONDS:
                return TimeUnit.NANOSECONDS;
            default:
                return null;
        }
    }

    @Override
    int update(KEvent kev) {
        if ((kev.fflags & ~KNOWN_FFLAGS) != 0) {
            throw new UnsupportedOperationException("kev=" + kev);
        }
        TimeUnit unit = getUnit(kev.fflags);
        if (unit == null) {
            return -UnixEmulator.EINVAL;
        }
        startNanos = System.nanoTime();
        delay = unit.toNanos(kev.data);
        told = 0;
        if ((kev.fflags & NOTE_ABSOLUTE) != 0) { // a time of the calendar
            Instant now = Instant.now();
            delay = Math.max(delay - TimeUnit.SECONDS.toNanos(now.getEpochSecond()) - now.getNano(), 0);
            flags |= KQueue.EV_ONESHOT;
        }
        return 0;
    }

    private long getCount() {
        if (delay == 0) {
            return 1; // at once, and not again
        }
        long count = (System.nanoTime() - startNanos) / delay;
        return (flags & KQueue.EV_ONESHOT) != 0 ? Math.min(count, 1) : count;
    }

    @Override
    boolean isReady() {
        return getCount() > told;
    }

    @Override
    void report(KEvent kev) {
        long count = getCount();
        kev.fflags = 0;
        kev.data = count - told; // how often it ran out
        told = count;
    }

}
