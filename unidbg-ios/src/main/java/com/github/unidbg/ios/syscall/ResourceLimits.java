package com.github.unidbg.ios.syscall;

import com.github.unidbg.Emulator;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.Syscall;
import com.sun.jna.Pointer;

import java.util.Arrays;
import java.util.Map;

/**
 * The limits of setrlimit, which the process reads and nothing enforces.
 */
public final class ResourceLimits {

    private static final int RLIMIT_STACK = 3;
    private static final int RLIMIT_CORE = 4;
    private static final int RLIMIT_NPROC = 7;
    private static final int RLIMIT_NOFILE = 8;
    private static final int COUNT = 9;

    /**
     * Has setrlimit fail for a limit above that of the system, which it takes for that one else.
     */
    private static final int RLIMIT_POSIX_FLAG = 0x1000;

    private static final long UNLIMITED = Long.MAX_VALUE;
    private static final int FIRST_FILES = 256;
    private static final int MAX_FILES = 10240; // kern.maxfilesperproc
    private static final int MAX_PROCESSES_PER_USER = 100; // kern.maxprocperuid
    private static final int MAX_PROCESSES = 200; // kern.maxproc

    private static final class Limit {
        private final long current, maximum;

        private Limit(long current, long maximum) {
            this.current = current;
            this.maximum = maximum;
        }
    }

    private final Credentials credentials;
    private final long stackSize;
    private final Limit[] limits = new Limit[COUNT];

    public ResourceLimits(Emulator<?> emulator, Credentials credentials) {
        this.credentials = credentials;
        this.stackSize = (long) Memory.STACK_SIZE_OF_PAGE * emulator.getPageSize();
        Arrays.fill(limits, new Limit(UNLIMITED, UNLIMITED));
        limits[RLIMIT_STACK] = new Limit(stackSize, stackSize);
        limits[RLIMIT_CORE] = new Limit(0, UNLIMITED);
        limits[RLIMIT_NPROC] = new Limit(MAX_PROCESSES_PER_USER, MAX_PROCESSES);
        limits[RLIMIT_NOFILE] = new Limit(FIRST_FILES, UNLIMITED);
    }

    /**
     * @return gives this back what the current process has now
     */
    public Runnable save() {
        Limit[] limits = this.limits.clone();
        return () -> System.arraycopy(limits, 0, this.limits, 0, COUNT);
    }

    public void addTo(Map<String, Syscall> calls) {
        calls.put("getrlimit", (emulator, arguments) -> get(arguments));
        calls.put("setrlimit", (emulator, arguments) -> set(arguments));
        calls.put("getdtablesize", (emulator, arguments) -> Math.min(limits[RLIMIT_NOFILE].current, MAX_FILES));
    }

    private static boolean isResource(int resource) {
        return resource >= 0 && resource < COUNT;
    }

    private int get(Arguments arguments) {
        int resource = arguments.getInt(0) & ~RLIMIT_POSIX_FLAG;
        if (!isResource(resource)) {
            return -UnixEmulator.EINVAL;
        }
        Pointer pointer = arguments.getPointer(1);
        pointer.setLong(0, limits[resource].current);
        pointer.setLong(8, limits[resource].maximum);
        return 0;
    }

    /**
     * @return what the kernel allows of a resource
     */
    private long getMaximum(int resource) {
        switch (resource) {
            case RLIMIT_STACK:
                return stackSize;
            case RLIMIT_NPROC:
                return MAX_PROCESSES;
            case RLIMIT_NOFILE:
                return MAX_FILES;
            default:
                return UNLIMITED;
        }
    }

    private int set(Arguments arguments) {
        int resource = arguments.getInt(0) & ~RLIMIT_POSIX_FLAG;
        boolean strict = (arguments.getInt(0) & RLIMIT_POSIX_FLAG) != 0 && resource != RLIMIT_NPROC;
        Pointer pointer = arguments.getPointer(1);
        long current = pointer.getLong(0);
        long maximum = pointer.getLong(8);
        if (!isResource(resource) || Long.compareUnsigned(current, maximum) > 0) {
            return -UnixEmulator.EINVAL;
        }
        Limit last = limits[resource];
        if (Long.compareUnsigned(maximum, last.maximum) > 0 && !credentials.isRoot()) {
            return -UnixEmulator.EPERM;
        }
        long allowed = getMaximum(resource);
        if (current != last.current && Long.compareUnsigned(current, allowed) > 0) {
            if (strict) {
                return -UnixEmulator.EINVAL;
            }
            current = allowed;
        }
        limits[resource] = new Limit(current, maximum == last.maximum || Long.compareUnsigned(maximum, allowed) <= 0 ? maximum : allowed);
        return 0;
    }

}
