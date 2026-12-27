package com.github.unidbg.signal;

import com.github.unidbg.Emulator;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.Syscall;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.IntConsumer;
import java.util.function.IntPredicate;
import java.util.function.LongSupplier;

/**
 * The three timers of setitimer: one for the time that passes, and two for the time that the process runs.
 */
public final class IntervalTimers {

    private static final Logger log = LoggerFactory.getLogger(IntervalTimers.class);

    public static final int SIGALRM = 14;
    public static final int SIGVTALRM = 26;
    public static final int SIGPROF = 27;

    /**
     * What each of them sends, by its number for setitimer: ITIMER_REAL, ITIMER_VIRTUAL and ITIMER_PROF.
     */
    private static final int[] SIGNALS = {SIGALRM, SIGVTALRM, SIGPROF};

    private static final int MICROS_PER_SECOND = 1000000;

    private final KernelTimer[] timers;

    /**
     * @param runClock gives how long the process has run
     */
    public IntervalTimers(LongSupplier runClock) {
        this.timers = new KernelTimer[]{new KernelTimer(System::nanoTime), new KernelTimer(runClock), new KernelTimer(runClock)};
    }

    public void addTo(Map<String, Syscall> calls) {
        calls.put("setitimer", this::set);
        calls.put("getitimer", this::get);
    }

    /**
     * Has the timer that sends the signal go on, if it has expired. Nothing for the signal of none.
     */
    public void goOn(int signum) {
        for (int i = 0; i < timers.length; i++) {
            if (SIGNALS[i] == signum) {
                timers[i].goOn();
            }
        }
    }

    public void stop() {
        for (KernelTimer timer : timers) {
            timer.stop(0);
        }
    }

    public boolean isRunning() {
        for (KernelTimer timer : timers) {
            if (timer.isRunning()) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param handled whether a handler for a signal runs: another one does not come before that has returned
     * @return how long until {@link #expire} sends a signal, Long.MAX_VALUE when it does not
     */
    public long getNextNanos(IntPredicate handled) {
        long next = Long.MAX_VALUE;
        for (int i = 0; i < timers.length; i++) {
            if (timers[i].isRunning() && !handled.test(SIGNALS[i])) {
                next = Math.min(next, timers[i].getRemainingNanos());
            }
        }
        return next;
    }

    /**
     * Sends the signals of the timers whose time has come.
     *
     * @return whether there was one
     */
    public boolean expire(IntPredicate handled, IntConsumer send) {
        boolean sent = false;
        for (int i = 0; i < timers.length; i++) {
            if (timers[i].isDue() && !handled.test(SIGNALS[i])) {
                timers[i].expire();
                send.accept(SIGNALS[i]);
                sent = true;
            }
        }
        return sent;
    }

    /**
     * @return null for a number that none has
     */
    private KernelTimer getTimer(int which) {
        return which >= 0 && which < timers.length ? timers[which] : null;
    }

    public int set(Emulator<?> emulator, Arguments arguments) {
        int which = arguments.getInt(0);
        Pointer value = arguments.getOptionalPointer(1);
        Pointer oldValue = arguments.getOptionalPointer(2);
        long intervalMicros = value == null ? 0 : getMicros(emulator, value);
        long micros = value == null ? 0 : getMicros(emulator, value.share(emulator.getPointerSize() * 2L));
        if (log.isDebugEnabled()) {
            log.debug("setitimer which={}, interval={}us, value={}us, oldValue={}, LR={}", which, intervalMicros, micros, oldValue, emulator.getContext().getLRPointer());
        }
        KernelTimer timer = getTimer(which);
        if (timer == null || intervalMicros < 0 || micros < 0) {
            return -UnixEmulator.EINVAL;
        }
        if (oldValue != null) {
            write(emulator, timer, oldValue);
        }
        if (micros == 0) {
            timer.stop(0);
        } else {
            timer.start(TimeUnit.MICROSECONDS.toNanos(micros), TimeUnit.MICROSECONDS.toNanos(intervalMicros));
        }
        emulator.getThreadDispatcher().limitRun();
        return 0;
    }

    public int get(Emulator<?> emulator, Arguments arguments) {
        return get(emulator, arguments, 1);
    }

    /**
     * @param index of the argument with the pointer to write the timer to
     */
    public int get(Emulator<?> emulator, Arguments arguments, int index) {
        KernelTimer timer = getTimer(arguments.getInt(0));
        if (timer == null) {
            return -UnixEmulator.EINVAL;
        }
        write(emulator, timer, arguments.getPointer(index));
        return 0;
    }

    /**
     * @return the microseconds of a struct timeval, negative for one that a kernel does not take
     */
    private static long getMicros(Emulator<?> emulator, Pointer time) {
        long seconds = emulator.is64Bit() ? time.getLong(0) : time.getInt(0);
        int micros = time.getInt(emulator.getPointerSize());
        return seconds < 0 || micros < 0 || micros >= MICROS_PER_SECOND ? -1 : TimeUnit.SECONDS.toMicros(seconds) + micros;
    }

    /**
     * Writes a struct itimerval, the interval and the time that is left.
     */
    private static void write(Emulator<?> emulator, KernelTimer timer, Pointer pointer) {
        int size = emulator.getPointerSize();
        long offset = 0;
        for (long nanos : new long[]{timer.getIntervalNanos(), timer.getRemainingNanos()}) {
            long micros = nanos == 0 ? 0 : Math.max(TimeUnit.NANOSECONDS.toMicros(nanos), 1); // 0 is for one that does not run
            for (long field : new long[]{micros / MICROS_PER_SECOND, micros % MICROS_PER_SECOND}) {
                if (size == 4) {
                    pointer.setInt(offset, (int) field);
                } else {
                    pointer.setLong(offset, field);
                }
                offset += size;
            }
        }
    }

}
