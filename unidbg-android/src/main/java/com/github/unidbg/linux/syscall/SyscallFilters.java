package com.github.unidbg.linux.syscall;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.thread.Task;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.UnixSyscallHandler;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.Syscall;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * What the threads of the guest set up with seccomp, to keep system calls from running or to handle them on their own. A thread
 * never gets rid of it.
 */
public final class SyscallFilters {

    private static final Logger log = LoggerFactory.getLogger(SyscallFilters.class);

    private static final int SECCOMP_MODE_STRICT = 1;
    private static final int SECCOMP_MODE_FILTER = 2;

    private static final int SECCOMP_SET_MODE_STRICT = 0;
    private static final int SECCOMP_SET_MODE_FILTER = 1;
    private static final int SECCOMP_GET_ACTION_AVAIL = 2;

    private static final int SECCOMP_FILTER_FLAG_TSYNC = 1;
    private static final int SECCOMP_FILTER_FLAG_NEW_LISTENER = 1 << 3;
    private static final int SECCOMP_FILTER_FLAG_TSYNC_ESRCH = 1 << 4;
    /** Those that only change what is logged and how the CPU speculates. */
    private static final int IGNORED_FLAGS = 1 << 1 | 1 << 2;

    private static final int SECCOMP_RET_KILL_PROCESS = 0x80000000;
    private static final int SECCOMP_RET_KILL_THREAD = 0;
    private static final int SECCOMP_RET_TRAP = 0x30000;
    private static final int SECCOMP_RET_ERRNO = 0x50000;
    private static final int SECCOMP_RET_USER_NOTIF = 0x7fc00000;
    private static final int SECCOMP_RET_TRACE = 0x7ff00000;
    private static final int SECCOMP_RET_LOG = 0x7ffc0000;
    private static final int SECCOMP_RET_ALLOW = 0x7fff0000;
    private static final int ACTION_MASK = 0xffff0000;
    private static final int MAX_ERRNO = 4095;

    private static final int AUDIT_ARCH_ARM = 0x40000028;
    private static final int AUDIT_ARCH_AARCH64 = 0xc00000b7;

    private static final int MAX_TOTAL_LENGTH = 32768; // with a penalty of 4 for each filter

    /**
     * read, write, exit and sigreturn.
     */
    private static final List<Integer> STRICT_CALLS_64 = Arrays.asList(63, 64, 93, 139), STRICT_CALLS_32 = Arrays.asList(3, 4, 1, 119);

    /**
     * Those of a thread. Several threads share the ones that they inherited.
     */
    private static final class Filter {
        private final FilterProgram program; // null in the strict mode
        private final Filter previous;

        private Filter(FilterProgram program, Filter previous) {
            this.program = program;
            this.previous = previous;
        }

        private int getTotalLength() {
            return program.getLength() + 4 + (previous == null ? 0 : previous.getTotalLength());
        }

        /**
         * @param filter null for a thread without any
         */
        private boolean isBuiltOn(Filter filter) {
            for (Filter current = this; current != null; current = current.previous) {
                if (current == filter) {
                    return true;
                }
            }
            return filter == null;
        }
    }

    private static final Filter STRICT = new Filter(null, null);

    /**
     * What Android 8 and later give an app. There it refuses what the C library does not call, here it lets everything pass.
     */
    private static final Filter APP = new Filter(FilterProgram.createReturn(SECCOMP_RET_ALLOW), null);

    private final Map<Integer, Filter> filters = new HashMap<>(); // by the ids of the threads
    private final ProcessOptions options;
    private final Credentials credentials;
    private final Function<Emulator<?>, Collection<Task>> threads;

    SyscallFilters(ProcessOptions options, Credentials credentials, Function<Emulator<?>, Collection<Task>> threads) {
        this.options = options;
        this.credentials = credentials;
        this.threads = threads;
    }

    void addTo(Map<String, Syscall> calls) {
        calls.put("seccomp", this::seccomp);
    }

    static int getThreadId(Emulator<?> emulator) {
        Task task = emulator.get(Task.TASK_KEY);
        return task == null ? emulator.getPid() : task.getId();
    }

    /**
     * A thread has at first what the one that makes it has.
     */
    void inherit(Emulator<?> emulator, int id) {
        Filter filter = filters.get(getThreadId(emulator));
        if (filter != null) {
            filters.put(id, filter);
        }
    }

    /**
     * @param thread its id
     * @return for PR_GET_SECCOMP and /proc/self/status
     */
    public int getMode(int thread) {
        Filter filter = filters.get(thread);
        return filter == null ? 0 : filter == STRICT ? SECCOMP_MODE_STRICT : SECCOMP_MODE_FILTER;
    }

    /**
     * @return how many filters the thread has
     */
    public int getCount(int thread) {
        int count = 0;
        for (Filter filter = filters.get(thread); filter != null && filter != STRICT; filter = filter.previous) {
            count++;
        }
        return count;
    }

    /**
     * Gives the process the filter of an app.
     */
    void setApp(Emulator<?> emulator) {
        filters.put(emulator.getPid(), APP);
    }

    /**
     * For PR_SET_SECCOMP.
     */
    int setMode(Emulator<?> emulator, long mode, Pointer program) {
        if (mode == SECCOMP_MODE_STRICT) {
            return setStrict(emulator);
        }
        return mode == SECCOMP_MODE_FILTER ? addFilter(emulator, 0, program) : -UnixEmulator.EINVAL;
    }

    private int seccomp(Emulator<?> emulator, Arguments arguments) {
        int operation = arguments.getInt(0);
        int flags = arguments.getInt(1);
        Pointer data = arguments.getOptionalPointer(2);
        switch (operation) {
            case SECCOMP_SET_MODE_STRICT:
                return flags == 0 && data == null ? setStrict(emulator) : -UnixEmulator.EINVAL;
            case SECCOMP_SET_MODE_FILTER:
                return addFilter(emulator, flags, data);
            case SECCOMP_GET_ACTION_AVAIL:
                return flags == 0 ? checkAction(arguments.getPointer(2).getInt(0)) : -UnixEmulator.EINVAL;
            default:
                log.warn("seccomp fails with EINVAL for an operation that is not implemented: operation={}, flags=0x{}, data={}", operation, Integer.toHexString(flags), data);
                return -UnixEmulator.EINVAL;
        }
    }

    private static int checkAction(int action) {
        switch (action) {
            case SECCOMP_RET_KILL_PROCESS:
            case SECCOMP_RET_KILL_THREAD:
            case SECCOMP_RET_TRAP:
            case SECCOMP_RET_ERRNO:
            case SECCOMP_RET_TRACE:
            case SECCOMP_RET_LOG:
            case SECCOMP_RET_ALLOW:
                return 0;
            default:
                return -UnixEmulator.EOPNOTSUPP;
        }
    }

    private int setStrict(Emulator<?> emulator) {
        Filter filter = filters.get(getThreadId(emulator));
        if (filter != null && filter != STRICT) {
            return -UnixEmulator.EINVAL;
        }
        filters.put(getThreadId(emulator), STRICT);
        return 0;
    }

    /**
     * @param address of a struct sock_fprog
     */
    private int addFilter(Emulator<?> emulator, int flags, Pointer address) {
        if ((flags & ~(IGNORED_FLAGS | SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_TSYNC_ESRCH)) != 0) {
            if ((flags & SECCOMP_FILTER_FLAG_NEW_LISTENER) != 0) {
                log.warn("seccomp fails with EINVAL, as there are no descriptors that tell of the calls: flags=0x{}", Integer.toHexString(flags));
            }
            return -UnixEmulator.EINVAL;
        }
        if (address == null) {
            return -UnixEmulator.EFAULT;
        }
        int length = address.getShort(0) & 0xffff;
        Pointer instructions = address.getPointer(emulator.getPointerSize());
        if (instructions == null || length == 0 || length > FilterProgram.MAX_LENGTH) {
            return -UnixEmulator.EINVAL;
        }
        if (!options.hasNoNewPrivileges() && !credentials.isRoot()) {
            return -UnixEmulator.EACCES;
        }
        byte[] data = instructions.getByteArray(0, length * FilterProgram.INSTRUCTION_SIZE);
        FilterProgram program = FilterProgram.create(data);
        Filter previous = filters.get(getThreadId(emulator));
        if (program == null || previous == STRICT) {
            return -UnixEmulator.EINVAL;
        }
        Filter filter = new Filter(program, previous);
        if (filter.getTotalLength() > MAX_TOTAL_LENGTH) {
            return -UnixEmulator.ENOMEM;
        }
        if ((flags & SECCOMP_FILTER_FLAG_TSYNC) != 0) {
            for (Task thread : threads.apply(emulator)) {
                Filter other = filters.get(thread.getId());
                if (!filter.isBuiltOn(other)) {
                    return (flags & SECCOMP_FILTER_FLAG_TSYNC_ESRCH) == 0 ? thread.getId() : -UnixEmulator.ESRCH;
                }
            }
            threads.apply(emulator).forEach(thread -> filters.put(thread.getId(), filter));
        }
        filters.put(getThreadId(emulator), filter);
        log.info("The guest has a filter of system calls with {} instructions: LR={}", length, emulator.getContext().getLRPointer());
        return 0;
    }

    /**
     * Has the filters of the thread decide about a system call.
     *
     * @param pc behind the instruction
     * @return whether the call does not run, and has its result already
     * @throws TrappedSyscallException for the signal that the guest handles
     * @throws BackendException        when the call ends the process
     */
    public boolean refuses(Emulator<?> emulator, int NR, UnidbgPointer pc) {
        if (filters.isEmpty()) {
            return false;
        }
        Filter filter = filters.get(getThreadId(emulator));
        if (filter == null || filter == APP) {
            return false;
        }
        if (filter == STRICT) {
            if ((emulator.is64Bit() ? STRICT_CALLS_64 : STRICT_CALLS_32).contains(NR)) {
                return false;
            }
            throw kill(NR, pc);
        }
        int arch = emulator.is64Bit() ? AUDIT_ARCH_AARCH64 : AUDIT_ARCH_ARM;
        int result = run(filter, createData(emulator, NR, arch, pc));
        int data = result & 0xffff;
        switch (result & ACTION_MASK) {
            case SECCOMP_RET_ALLOW:
                return false;
            case SECCOMP_RET_LOG:
                log.info("A filter of the guest logs the system call {}: LR={}", NR, emulator.getContext().getLRPointer());
                return false;
            case SECCOMP_RET_ERRNO:
                returnResult(emulator, -Math.min(data, MAX_ERRNO));
                return true;
            case SECCOMP_RET_TRACE: // there is no tracer
            case SECCOMP_RET_USER_NOTIF: // and nobody who listens
                returnResult(emulator, -UnixEmulator.ENOSYS);
                return true;
            case SECCOMP_RET_TRAP:
                throw new TrappedSyscallException(NR, arch, data, pc.peer);
            default:
                throw kill(NR, pc);
        }
    }

    private static void returnResult(Emulator<?> emulator, int result) {
        ((UnixSyscallHandler<?>) emulator.getSyscallHandler()).returnResult(emulator, result);
    }

    /**
     * @return the strictest result, which is the least one. Of the same action it is that of the newest filter.
     */
    private static int run(Filter newest, ByteBuffer data) {
        int result = SECCOMP_RET_ALLOW;
        for (Filter filter = newest; filter != null; filter = filter.previous) {
            int current = filter.program.run(data);
            if ((current & ACTION_MASK) < (result & ACTION_MASK)) {
                result = current;
            }
        }
        return result;
    }

    private static ByteBuffer createData(Emulator<?> emulator, int NR, int arch, UnidbgPointer pc) {
        ByteBuffer data = ByteBuffer.allocate(FilterProgram.DATA_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        data.putInt(NR).putInt(arch).putLong(pc.peer);
        Arguments arguments = new Arguments(emulator);
        while (data.hasRemaining()) {
            data.putLong(arguments.getLong((data.position() - 16) / 8));
        }
        return data;
    }

    private static BackendException kill(int NR, UnidbgPointer pc) {
        return new BackendException("The guest has itself ended by seccomp for the system call " + NR + " at " + pc);
    }

}
