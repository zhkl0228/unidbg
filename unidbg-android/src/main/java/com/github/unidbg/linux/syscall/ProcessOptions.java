package com.github.unidbg.linux.syscall;

import com.github.unidbg.Emulator;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.thread.Task;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.Syscall;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collection;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

/**
 * What prctl keeps for the process, of which only seccomp depends on something here.
 */
public final class ProcessOptions {

    private static final Logger log = LoggerFactory.getLogger(ProcessOptions.class);

    private static final int FRIDA = 0x46524944; // "FRID", which only its gadget asks for and no kernel has
    private static final int PR_SET_PDEATHSIG = 1;
    private static final int PR_GET_PDEATHSIG = 2;
    private static final int PR_GET_DUMPABLE = 3;
    private static final int PR_SET_DUMPABLE = 4;
    private static final int PR_GET_KEEPCAPS = 7;
    private static final int PR_SET_KEEPCAPS = 8;
    private static final int PR_GET_SECCOMP = 21;
    private static final int PR_SET_SECCOMP = 22;
    private static final int PR_CAPBSET_READ = 23;
    private static final int PR_CAPBSET_DROP = 24;
    private static final int PR_GET_SECUREBITS = 27;
    private static final int PR_SET_SECUREBITS = 28;
    private static final int PR_SET_TIMERSLACK = 29;
    private static final int PR_GET_TIMERSLACK = 30;
    private static final int PR_SET_CHILD_SUBREAPER = 36;
    private static final int PR_GET_CHILD_SUBREAPER = 37;
    private static final int PR_SET_NO_NEW_PRIVS = 38;
    private static final int PR_GET_NO_NEW_PRIVS = 39;
    private static final int PR_SET_THP_DISABLE = 41;
    private static final int PR_GET_THP_DISABLE = 42;

    private static final int DEFAULT_TIMER_SLACK = 50000; // nanoseconds

    private final Credentials credentials;
    private final SyscallFilters filters;

    /**
     * By the option that sets it, 0 for one that is not in it. That of PR_SET_DUMPABLE is so too: once a child of zygote has done
     * setresuid to the uid of the app, it is that of /proc/sys/fs/suid_dumpable, 0 by default on Android.
     */
    private final Map<Integer, Integer> values = new HashMap<>();

    private long droppedCapabilities; // of the bounding set, a bit for each

    /**
     * @param threads gives those of the guest
     */
    public ProcessOptions(Credentials credentials, Function<Emulator<?>, Collection<Task>> threads) {
        this.credentials = credentials;
        this.filters = new SyscallFilters(this, credentials, threads);
    }

    public void addTo(Map<String, Syscall> calls) {
        filters.addTo(calls);
    }

    /**
     * @return gives this back what the current process has now
     */
    public Runnable save() {
        Map<Integer, Integer> values = new HashMap<>(this.values);
        long droppedCapabilities = this.droppedCapabilities;
        return () -> {
            this.values.clear();
            this.values.putAll(values);
            this.droppedCapabilities = droppedCapabilities;
        };
    }

    /**
     * A child of the process does not get all that this has.
     */
    public void onForked() {
        values.remove(PR_SET_PDEATHSIG);
        values.remove(PR_SET_CHILD_SUBREAPER);
    }

    public SyscallFilters getFilters() {
        return filters;
    }

    /**
     * @param id of a new thread, which has what the one has that makes it
     */
    public void inherit(Emulator<?> emulator, int id) {
        filters.inherit(emulator, id);
    }

    /**
     * What zygote does for an app: it can never get a capability, and since Android 8 it has a filter for its system calls.
     */
    public void setApp(Emulator<?> emulator, int sdk) {
        droppedCapabilities = Credentials.getCapabilities(emulator);
        if (sdk >= Credentials.ANDROID_8) {
            filters.setApp(emulator);
        }
    }

    /**
     * @return the capabilities that the process may get
     */
    public long getBoundingSet(Emulator<?> emulator) {
        return Credentials.getVisible(emulator, ~droppedCapabilities);
    }

    public boolean hasNoNewPrivileges() {
        return get(PR_SET_NO_NEW_PRIVS) == 1;
    }

    private int get(int option) {
        return values.getOrDefault(option, 0);
    }

    private int set(int option, long value, int max) {
        if (value < 0 || value > max) {
            return -UnixEmulator.EINVAL;
        }
        values.put(option, (int) value);
        return 0;
    }

    /**
     * @param argument the one after the option
     * @param pointer  the same, for an option that gives something there
     * @param next     the one behind that
     */
    public int call(Emulator<?> emulator, int option, long argument, UnidbgPointer pointer, Pointer next) {
        switch (option) {
            case PR_SET_PDEATHSIG:
                return set(option, argument, 64);
            case PR_GET_PDEATHSIG:
                pointer.setInt(0, get(PR_SET_PDEATHSIG));
                return 0;
            case PR_SET_DUMPABLE:
            case PR_SET_KEEPCAPS:
                return set(option, argument, 1);
            case PR_GET_DUMPABLE:
                return get(PR_SET_DUMPABLE);
            case PR_GET_KEEPCAPS:
                return get(PR_SET_KEEPCAPS);
            case PR_GET_SECCOMP:
                return filters.getMode(SyscallFilters.getThreadId(emulator));
            case PR_SET_SECCOMP:
                return filters.setMode(emulator, argument, next);
            case PR_CAPBSET_READ:
                return Credentials.isCapability(emulator, argument) ? (int) (~droppedCapabilities >> argument & 1) : -UnixEmulator.EINVAL;
            case PR_CAPBSET_DROP:
                return dropCapability(emulator, argument);
            case PR_SET_SECUREBITS:
                return credentials.isRoot() ? set(option, argument, 0xff) : -UnixEmulator.EPERM;
            case PR_GET_SECUREBITS:
                return get(PR_SET_SECUREBITS);
            case PR_SET_TIMERSLACK:
                return set(option, argument, Integer.MAX_VALUE);
            case PR_GET_TIMERSLACK:
                return get(PR_SET_TIMERSLACK) == 0 ? DEFAULT_TIMER_SLACK : get(PR_SET_TIMERSLACK);
            case PR_SET_CHILD_SUBREAPER:
            case PR_SET_THP_DISABLE:
                return set(option, argument == 0 ? 0 : 1, 1);
            case PR_GET_CHILD_SUBREAPER:
                pointer.setInt(0, get(PR_SET_CHILD_SUBREAPER));
                return 0;
            case PR_GET_THP_DISABLE:
                return get(PR_SET_THP_DISABLE);
            case PR_SET_NO_NEW_PRIVS:
                return argument == 1 ? set(option, 1, 1) : -UnixEmulator.EINVAL; // for good
            case PR_GET_NO_NEW_PRIVS:
                return get(PR_SET_NO_NEW_PRIVS);
            case FRIDA:
                return -UnixEmulator.EINVAL;
            default:
                log.warn("prctl fails with EINVAL for an option that is not implemented: option={}, argument=0x{}", option, Long.toHexString(argument));
                return -UnixEmulator.EINVAL;
        }
    }

    private int dropCapability(Emulator<?> emulator, long capability) {
        if (!credentials.isRoot()) {
            return -UnixEmulator.EPERM;
        }
        if (!Credentials.isCapability(emulator, capability)) {
            return -UnixEmulator.EINVAL;
        }
        droppedCapabilities |= 1L << capability;
        return 0;
    }

}
