package com.github.unidbg.ios.syscall;

import com.github.unidbg.Emulator;
import com.github.unidbg.ios.DarwinSyscallHandler;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.ProcessIds;
import com.github.unidbg.unix.syscall.Syscall;
import com.sun.jna.Pointer;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * What the process and its threads get of the processor and of the disk. That changes nothing here but what the guest reads.
 */
public final class Priorities {

    private static final int PRIO_PROCESS = 0;
    private static final int PRIO_PGRP = 1;
    private static final int PRIO_USER = 2;
    private static final int PRIO_DARWIN_THREAD = 3;
    private static final int PRIO_DARWIN_PROCESS = 4;

    private static final int PRIO_MAX = 20; // the least of the processor
    private static final int PRIO_DARWIN_BG = 0x1000;

    /**
     * What an id is of the process instead of the one of a thread.
     */
    private static final int PROCESS = -1;

    private final Credentials credentials;
    private final ProcessIds processIds;
    private int nice;
    private final Set<Integer> background = new HashSet<>(); // the ids of the threads, or PROCESS

    public Priorities(Credentials credentials, ProcessIds processIds) {
        this.credentials = credentials;
        this.processIds = processIds;
    }

    /**
     * @return gives this back what the current process has now
     */
    public Runnable save() {
        int nice = this.nice;
        Set<Integer> background = new HashSet<>(this.background);
        Map<Integer, Integer> policies = new HashMap<>(this.policies);
        return () -> {
            this.nice = nice;
            this.background.clear();
            this.background.addAll(background);
            this.policies.clear();
            this.policies.putAll(policies);
        };
    }

    public void addTo(Map<String, Syscall> calls) {
        calls.put("getpriority", this::get);
        calls.put("setpriority", this::set);
        calls.put("iopolicysys", this::changePolicy);
    }

    /**
     * @return 0, or a negative errno for another process
     */
    private int check(Emulator<?> emulator, int which, int who) {
        boolean known;
        switch (which) {
            case PRIO_PROCESS:
            case PRIO_DARWIN_PROCESS:
                known = ProcessIds.isSelf(emulator, who);
                break;
            case PRIO_PGRP:
                known = who == 0 || who == processIds.getGroup(emulator);
                break;
            case PRIO_USER:
                known = who == 0 || who == credentials.getEffectiveUid();
                break;
            case PRIO_DARWIN_THREAD:
                return who == 0 ? 0 : -UnixEmulator.EINVAL;
            default:
                return -UnixEmulator.EINVAL;
        }
        return who < 0 ? -UnixEmulator.EINVAL : known ? 0 : -UnixEmulator.ESRCH;
    }

    private long get(Emulator<?> emulator, Arguments arguments) {
        int which = arguments.getInt(0);
        int result = check(emulator, which, arguments.getInt(1));
        if (result != 0) {
            return result;
        }
        switch (which) {
            case PRIO_DARWIN_THREAD:
                return background.contains(DarwinSyscallHandler.getThreadId(emulator)) ? 1 : 0;
            case PRIO_DARWIN_PROCESS:
                return background.contains(PROCESS) ? 1 : 0;
            default:
                return nice & 0xffffffffL; // a negative one is not an error
        }
    }

    private int set(Emulator<?> emulator, Arguments arguments) {
        int which = arguments.getInt(0);
        int priority = arguments.getInt(2);
        int result = check(emulator, which, arguments.getInt(1));
        if (result != 0) {
            return result;
        }
        if (which == PRIO_DARWIN_THREAD || which == PRIO_DARWIN_PROCESS) {
            int id = which == PRIO_DARWIN_THREAD ? DarwinSyscallHandler.getThreadId(emulator) : PROCESS;
            if (priority == PRIO_DARWIN_BG) {
                background.add(id);
            } else {
                background.remove(id);
            }
            return 0;
        }
        int value = Math.max(Math.min(priority, PRIO_MAX), -PRIO_MAX);
        if (value < nice && !credentials.isRoot()) {
            return -UnixEmulator.EACCES;
        }
        nice = value;
        return 0;
    }

    private static final int IOPOL_CMD_GET = 1;
    private static final int IOPOL_CMD_SET = 2;
    private static final int IOPOL_SCOPE_PROCESS = 0;
    private static final int IOPOL_SCOPE_THREAD = 1;
    private static final int IOPOL_TYPE_DISK = 0;
    private static final int IOPOL_DEFAULT = 0;
    private static final int IOPOL_IMPORTANT = 1;
    private static final int IOPOL_STANDARD = 5; // the last one

    private final Map<Integer, Integer> policies = new HashMap<>(); // by the id of the thread, or PROCESS

    /**
     * For the disk only: the other type of iOS 7 says whether names differ by their case, which they always do here.
     */
    private int changePolicy(Emulator<?> emulator, Arguments arguments) {
        int command = arguments.getInt(0);
        Pointer parameters = arguments.getPointer(1); // scope, type and policy
        int scope = parameters.getInt(0);
        int policy = parameters.getInt(8);
        if (parameters.getInt(4) != IOPOL_TYPE_DISK || scope != IOPOL_SCOPE_PROCESS && scope != IOPOL_SCOPE_THREAD) {
            return -UnixEmulator.EINVAL;
        }
        int id = scope == IOPOL_SCOPE_THREAD ? DarwinSyscallHandler.getThreadId(emulator) : PROCESS;
        switch (command) {
            case IOPOL_CMD_GET:
                parameters.setInt(8, policies.getOrDefault(id, IOPOL_IMPORTANT));
                return 0;
            case IOPOL_CMD_SET:
                if (policy < IOPOL_DEFAULT || policy > IOPOL_STANDARD) {
                    return -UnixEmulator.EINVAL;
                }
                policies.put(id, policy == IOPOL_DEFAULT ? IOPOL_IMPORTANT : policy);
                return 0;
            default:
                return -UnixEmulator.EINVAL;
        }
    }

}
