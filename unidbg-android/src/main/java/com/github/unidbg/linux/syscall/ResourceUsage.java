package com.github.unidbg.linux.syscall;

import com.github.unidbg.Emulator;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadDispatcher;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.Syscall;
import com.sun.jna.Pointer;

import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import java.util.function.ToIntFunction;

/**
 * How long the guest ran. All of it is time of the user: what the kernel does here is done by Java.
 */
public final class ResourceUsage {

    private static final int RUSAGE_CHILDREN = -1;
    private static final int RUSAGE_SELF = 0;
    private static final int RUSAGE_THREAD = 1;

    private static final int WORDS = 18; // of struct rusage: two of struct timeval and 14 numbers
    private static final int MAX_RESIDENT_SIZE = 4;

    /** The USER_HZ of Linux is 100. */
    private static final long NANOS_PER_TICK = TimeUnit.MILLISECONDS.toNanos(10);

    /**
     * The kernel lets its count of ticks begin 5 minutes before it is 0 in 32 bits, which was 250 times in a second.
     */
    private static final long TICKS_AT_START = ((1L << 32) / 250 - 300) * 100;

    private final LongSupplier uptime;
    private final ToIntFunction<Emulator<?>> residentSize;

    /**
     * @param uptime       the nanoseconds since the system started
     * @param residentSize how much memory the process has, in KB
     */
    public ResourceUsage(LongSupplier uptime, ToIntFunction<Emulator<?>> residentSize) {
        this.uptime = uptime;
        this.residentSize = residentSize;
    }

    public void addTo(Map<String, Syscall> calls) {
        calls.put("getrusage", this::getUsage);
        calls.put("times", this::getTimes);
    }

    private int getUsage(Emulator<?> emulator, Arguments arguments) {
        Pointer usage = arguments.getPointer(1);
        ThreadDispatcher dispatcher = emulator.getThreadDispatcher();
        switch (arguments.getInt(0)) {
            case RUSAGE_CHILDREN:
                return write(emulator, usage, 0, 0);
            case RUSAGE_SELF:
                return write(emulator, usage, dispatcher.getRunNanos(), residentSize.applyAsInt(emulator));
            case RUSAGE_THREAD:
                Task task = emulator.get(Task.TASK_KEY);
                return write(emulator, usage, dispatcher.getRunNanos(task), residentSize.applyAsInt(emulator));
            default:
                return -UnixEmulator.EINVAL;
        }
    }

    private static int write(Emulator<?> emulator, Pointer usage, long nanos, int residentSize) {
        long micros = TimeUnit.NANOSECONDS.toMicros(nanos);
        long[] words = new long[WORDS];
        words[0] = micros / 1000000;
        words[1] = micros % 1000000;
        words[MAX_RESIDENT_SIZE] = residentSize;
        writeWords(emulator, usage, words);
        return 0;
    }

    private static void writeWords(Emulator<?> emulator, Pointer pointer, long[] words) {
        for (int i = 0; i < words.length; i++) {
            if (emulator.is64Bit()) {
                pointer.setLong(i * 8L, words[i]);
            } else {
                pointer.setInt(i * 4L, (int) words[i]);
            }
        }
    }

    /**
     * @return a time in ticks
     */
    private long getTimes(Emulator<?> emulator, Arguments arguments) {
        Pointer times = arguments.getOptionalPointer(0);
        if (times != null) {
            writeWords(emulator, times, new long[] {emulator.getThreadDispatcher().getRunNanos() / NANOS_PER_TICK, 0, 0, 0});
        }
        return TICKS_AT_START + uptime.getAsLong() / NANOS_PER_TICK;
    }

}
