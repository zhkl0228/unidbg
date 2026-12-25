package com.github.unidbg.unix.struct;

import com.github.unidbg.Emulator;
import com.github.unidbg.pointer.UnidbgStructure;
import com.sun.jna.Pointer;

import java.util.concurrent.TimeUnit;

public abstract class TimeSpec extends UnidbgStructure {

    private static final long NANOS_PER_SECOND = 1000000000L;

    public static TimeSpec createTimeSpec(Emulator<?> emulator, Pointer ptr) {
        if (ptr == null) {
            return null;
        }
        TimeSpec timeSpec = emulator.is32Bit() ? new TimeSpec32(ptr) : new TimeSpec64(ptr);
        timeSpec.unpack();
        return timeSpec;
    }

    public TimeSpec(Pointer p) {
        super(p);
    }

    public abstract long getTvSec();
    public abstract long getTvNsec();

    public long toMillis() {
        return getTvSec() * 1000L + getTvNsec() / 1000000L;
    }

    public void setMillis(long millis) {
        if (millis < 0) {
            millis = 0;
        }
        long tvSec = millis / 1000L;
        long tvNsec = millis % 1000L * 1000000L;

        setTv(tvSec, tvNsec);
    }

    /**
     * @return the most that a long holds for what is longer
     */
    public long toNanos() {
        long nanos = TimeUnit.SECONDS.toNanos(getTvSec()) + getTvNsec();
        return nanos < 0 ? Long.MAX_VALUE : nanos;
    }

    public void setNanos(long nanos) {
        setTv(nanos / NANOS_PER_SECOND, nanos % NANOS_PER_SECOND);
    }

    /**
     * @return whether Linux takes it for the time that a call waits
     */
    public boolean isValid() {
        return getTvSec() >= 0 && getTvNsec() >= 0 && getTvNsec() < NANOS_PER_SECOND;
    }

    protected abstract void setTv(long tvSec, long tvNsec);

}
