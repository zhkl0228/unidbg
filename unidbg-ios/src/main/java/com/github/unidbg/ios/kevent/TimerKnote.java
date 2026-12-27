package com.github.unidbg.ios.kevent;

import com.github.unidbg.ios.MachTime;
import com.github.unidbg.unix.UnixEmulator;

import java.time.Instant;
import java.util.concurrent.TimeUnit;
import java.util.function.LongUnaryOperator;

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
    private static final int NOTE_MACH_CONTINUOUS_TIME = 0x00000080; /* the time also runs while the device sleeps, which it never does */
    private static final int NOTE_MACHTIME = 0x00000100; /* data is mach absolute time units */
    private static final int KNOWN_FFLAGS = NOTE_SECONDS | NOTE_USECONDS | NOTE_NSECONDS | NOTE_ABSOLUTE | NOTE_LEEWAY | NOTE_CRITICAL | NOTE_BACKGROUND | NOTE_MACH_CONTINUOUS_TIME | NOTE_MACHTIME;

    private long startNanos;
    private long delay; // nanoseconds until it runs out, and then again unless it does so once; less than 0 is more than 292 years, so never
    private long told; // how often it ran out, as far as the guest knows

    TimerKnote(KEvent kev) {
        super(kev);
        flags |= EV_CLEAR;
    }

    /**
     * @return what makes nanoseconds of the data, null when the guest gives more than one unit
     */
    private static LongUnaryOperator getUnit(int fflags) {
        switch (fflags & (NOTE_SECONDS | NOTE_USECONDS | NOTE_NSECONDS | NOTE_MACHTIME)) {
            case 0:
                return TimeUnit.MILLISECONDS::toNanos;
            case NOTE_SECONDS:
                return TimeUnit.SECONDS::toNanos;
            case NOTE_USECONDS:
                return TimeUnit.MICROSECONDS::toNanos;
            case NOTE_NSECONDS:
                return TimeUnit.NANOSECONDS::toNanos;
            case NOTE_MACHTIME:
                return MachTime::toNanos;
            default:
                return null;
        }
    }

    @Override
    int update(KEvent kev) {
        if ((kev.fflags & ~KNOWN_FFLAGS) != 0) {
            throw new UnsupportedOperationException("kev=" + kev);
        }
        LongUnaryOperator unit = getUnit(kev.fflags);
        if (unit == null) {
            return -UnixEmulator.EINVAL;
        }
        startNanos = System.nanoTime();
        delay = unit.applyAsLong(kev.data);
        told = 0;
        if ((kev.fflags & NOTE_ABSOLUTE) != 0) {
            long now = (kev.fflags & NOTE_MACHTIME) != 0 ? startNanos : getCalendarNanos();
            delay = Long.compareUnsigned(delay, now) > 0 ? delay - now : 0; // libdispatch of iOS 10 adds INT64_MAX to the time
            flags |= EventQueue.EV_ONESHOT;
        }
        return 0;
    }

    private static long getCalendarNanos() {
        Instant now = Instant.now();
        return TimeUnit.SECONDS.toNanos(now.getEpochSecond()) + now.getNano();
    }

    @Override
    boolean updatesPriority(KEvent kev) {
        return true;
    }

    private long getCount() {
        if (delay == 0) {
            return 1; // at once, and not again
        }
        long count = (System.nanoTime() - startNanos) / delay;
        return (flags & EventQueue.EV_ONESHOT) != 0 ? Math.min(count, 1) : count;
    }

    @Override
    boolean isReady() {
        return getCount() > told;
    }

    @Override
    void report(KEvent kev, MessageArea area) {
        long count = getCount();
        kev.fflags = 0;
        kev.data = count - told; // how often it ran out
        told = count;
    }

}
