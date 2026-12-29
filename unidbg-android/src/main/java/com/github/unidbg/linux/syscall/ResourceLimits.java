package com.github.unidbg.linux.syscall;

import com.github.unidbg.Emulator;
import com.github.unidbg.linux.BionicLinker;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.ProcessIds;
import com.github.unidbg.unix.syscall.Syscall;
import com.sun.jna.Pointer;

import java.util.Arrays;
import java.util.Map;
import java.util.function.IntSupplier;

/**
 * The limits of the process, which the guest can change and which limit nothing. At first they are those of the kernel and of
 * init.rc in the version of Android.
 */
public final class ResourceLimits {

    private static final int RLIMIT_STACK = 3;
    private static final int RLIMIT_CORE = 4;
    private static final int RLIMIT_RSS = 5;
    private static final int RLIMIT_NPROC = 6;
    private static final int RLIMIT_NOFILE = 7;
    private static final int RLIMIT_MEMLOCK = 8;
    private static final int RLIMIT_SIGPENDING = 11;
    private static final int RLIMIT_MSGQUEUE = 12;
    private static final int RLIMIT_NICE = 13;
    private static final int RLIMIT_RTPRIO = 14;
    private static final int COUNT = 16;

    private static final long UNLIMITED = -1;

    /**
     * Half as many as have room for their stacks in the kernel in an eighth of the memory, which is that of a device with 2 GB.
     */
    private static final int THREADS = 8192;

    private static final class Limit {
        private final long current, maximum;

        private Limit(long current, long maximum) {
            this.current = current;
            this.maximum = maximum;
        }
    }

    private final Credentials credentials;
    private final IntSupplier sdk;
    private Limit[] limits; // made when the version is known

    public ResourceLimits(Credentials credentials, IntSupplier sdk) {
        this.credentials = credentials;
        this.sdk = sdk;
    }

    public void addTo(Map<String, Syscall> calls) {
        calls.put("prlimit64", this::prlimit);
        calls.put("getrlimit", this::getLimit);
        calls.put("ugetrlimit", this::getLimit);
        calls.put("setrlimit", this::setLimit);
    }

    /**
     * @return gives this back what the current process has now
     */
    public Runnable save() {
        Limit[] limits = this.limits == null ? null : this.limits.clone();
        return () -> this.limits = limits == null ? null : limits.clone();
    }

    private Limit[] getLimits(Emulator<?> emulator) {
        if (limits == null) {
            limits = new Limit[COUNT];
            Arrays.fill(limits, new Limit(UNLIMITED, UNLIMITED));
            limits[RLIMIT_STACK] = new Limit((long) Memory.STACK_SIZE_OF_PAGE * emulator.getPageSize(), UNLIMITED);
            limits[RLIMIT_CORE] = new Limit(0, UNLIMITED);
            limits[RLIMIT_NPROC] = new Limit(THREADS, THREADS);
            limits[RLIMIT_NOFILE] = sdk.getAsInt() == BionicLinker.SDK ? new Limit(32768, 32768) : new Limit(1024, 4096);
            limits[RLIMIT_MEMLOCK] = new Limit(0x10000, 0x10000);
            limits[RLIMIT_SIGPENDING] = new Limit(THREADS, THREADS);
            limits[RLIMIT_MSGQUEUE] = new Limit(819200, 819200);
            limits[RLIMIT_NICE] = new Limit(40, 40);
            limits[RLIMIT_RTPRIO] = new Limit(0, 0);
        }
        return limits;
    }

    /**
     * As in /proc/self/limits, with the unit of those that have one.
     */
    private static final String[][] NAMES = {
            {"Max cpu time", "seconds"}, {"Max file size", "bytes"}, {"Max data size", "bytes"}, {"Max stack size", "bytes"},
            {"Max core file size", "bytes"}, {"Max resident set", "bytes"}, {"Max processes", "processes"}, {"Max open files", "files"},
            {"Max locked memory", "bytes"}, {"Max address space", "bytes"}, {"Max file locks", "locks"}, {"Max pending signals", "signals"},
            {"Max msgqueue size", "bytes"}, {"Max nice priority"}, {"Max realtime priority"}, {"Max realtime timeout", "us"},
    };

    /**
     * @return the content of /proc/self/limits
     */
    public String toTable(Emulator<?> emulator) {
        StringBuilder table = new StringBuilder(String.format("%-25s %-20s %-20s %-10s\n", "Limit", "Soft Limit", "Hard Limit", "Units"));
        for (int i = 0; i < COUNT; i++) {
            Limit limit = getLimits(emulator)[i];
            table.append(String.format("%-25s %-20s %-20s ", NAMES[i][0], toString(limit.current), toString(limit.maximum)));
            table.append(NAMES[i].length == 1 ? "\n" : String.format("%-10s\n", NAMES[i][1]));
        }
        return table.toString();
    }

    private static String toString(long limit) {
        return limit == UNLIMITED ? "unlimited" : Long.toUnsignedString(limit);
    }

    /**
     * @return how many signals may wait
     */
    public long getSignalLimit(Emulator<?> emulator) {
        return getLimits(emulator)[RLIMIT_SIGPENDING].current;
    }

    /**
     * @return the limit of the resident set as /proc/self/stat has it, where "unlimited" is a number of the size of a pointer
     */
    public String getResidentLimit(Emulator<?> emulator) {
        long limit = getLimits(emulator)[RLIMIT_RSS].current;
        return Long.toUnsignedString(sdk.getAsInt() == 19 ? limit & 0xffffffffL : limit);
    }

    private static boolean isResource(int resource) {
        return resource >= 0 && resource < COUNT;
    }

    private int getLimit(Emulator<?> emulator, Arguments arguments) {
        int resource = arguments.getInt(0);
        if (!isResource(resource)) {
            return -UnixEmulator.EINVAL;
        }
        Pointer pointer = arguments.getPointer(1);
        Limit limit = getLimits(emulator)[resource];
        if (emulator.is64Bit()) {
            write(pointer, limit);
        } else {
            pointer.setInt(0, (int) limit.current);
            pointer.setInt(4, (int) limit.maximum);
        }
        return 0;
    }

    private int setLimit(Emulator<?> emulator, Arguments arguments) {
        Pointer pointer = arguments.getPointer(1);
        Limit limit = emulator.is64Bit() ? read(pointer) : new Limit(toLimit(pointer.getInt(0)), toLimit(pointer.getInt(4)));
        return setLimit(emulator, arguments.getInt(0), limit);
    }

    private static long toLimit(int value) {
        return value == UNLIMITED ? UNLIMITED : value & 0xffffffffL;
    }

    /**
     * The struct has numbers of 64 bits in 32-bit code too.
     */
    private int prlimit(Emulator<?> emulator, Arguments arguments) {
        int resource = arguments.getInt(1);
        Pointer newLimit = arguments.getOptionalPointer(2);
        Pointer oldLimit = arguments.getOptionalPointer(3);
        if (!isResource(resource)) {
            return -UnixEmulator.EINVAL;
        }
        if (!ProcessIds.isSelf(emulator, arguments.getInt(0))) {
            return -UnixEmulator.ESRCH;
        }
        Limit old = getLimits(emulator)[resource];
        int result = newLimit == null ? 0 : setLimit(emulator, resource, read(newLimit));
        if (result == 0 && oldLimit != null) {
            write(oldLimit, old);
        }
        return result;
    }

    private int setLimit(Emulator<?> emulator, int resource, Limit limit) {
        if (!isResource(resource) || Long.compareUnsigned(limit.current, limit.maximum) > 0) {
            return -UnixEmulator.EINVAL;
        }
        Limit[] limits = getLimits(emulator);
        if (Long.compareUnsigned(limit.maximum, limits[resource].maximum) > 0 && !credentials.isRoot()) {
            return -UnixEmulator.EPERM;
        }
        limits[resource] = limit;
        return 0;
    }

    private static Limit read(Pointer pointer) {
        return new Limit(pointer.getLong(0), pointer.getLong(8));
    }

    private static void write(Pointer pointer, Limit limit) {
        pointer.setLong(0, limit.current);
        pointer.setLong(8, limit.maximum);
    }

}
