package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.signal.Signals;
import com.github.unidbg.thread.GuestProcess;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.ProcessIds;
import com.github.unidbg.unix.syscall.Syscall;
import com.sun.jna.Pointer;
import org.apache.commons.codec.binary.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;
import java.util.function.Predicate;

/**
 * The calls for other processes, of which there are only those that the guest has made with fork: none runs another program.
 */
final class Processes {

    private static final Logger log = LoggerFactory.getLogger(Processes.class);

    private final DarwinSyscallHandler handler;
    private final Emulator<DarwinFileIO> emulator;
    private final ProcessIds processIds;

    Processes(DarwinSyscallHandler handler, Emulator<DarwinFileIO> emulator, ProcessIds processIds) {
        this.handler = handler;
        this.emulator = emulator;
        this.processIds = processIds;
    }

    void addTo(Map<String, Syscall> calls) {
        for (String suffix : new String[]{"", "_nocancel"}) {
            calls.put("wait4" + suffix, (emulator, arguments) -> waitForStatus(arguments));
            calls.put("waitid" + suffix, (emulator, arguments) -> waitForInfo(arguments));
        }
        calls.put("vfork", (emulator, arguments) -> handler.startProcess(emulator, true));
        calls.put("posix_spawn", (emulator, arguments) -> run(1));
        calls.put("execve", (emulator, arguments) -> run(0));
        calls.put("__mac_execve", (emulator, arguments) -> run(0));
        calls.put("ptrace", this::trace);
        calls.put("abort_with_payload", (emulator, arguments) -> handler.abort(emulator, describeReason(arguments, 0)));
        calls.put("terminate_with_payload", this::terminate);
        calls.put("memorystatus_control", this::controlMemory);
    }

    private static final int WNOHANG = 1, WEXITED = 4, WSTOPPED = 8, WCONTINUED = 0x10, WNOWAIT = 0x20;
    private static final int RUSAGE_SIZE = 144;

    /**
     * int pid, int *status, int options, struct rusage *rusage
     */
    private int waitForStatus(Arguments arguments) {
        int pid = arguments.getInt(0);
        Pointer status = arguments.getOptionalPointer(1);
        int options = arguments.getInt(2);
        Pointer usage = arguments.getOptionalPointer(3);
        log.debug("wait4 pid={}, status={}, options=0x{}, usage={}", pid, status, Integer.toHexString(options), usage);
        if (pid == Integer.MIN_VALUE) {
            return -UnixEmulator.EINVAL;
        }
        return DarwinSyscallHandler.waitForChild(emulator, processIds.select(emulator, pid), true, (options & WNOHANG) == 0, child -> {
            emulator.getThreadDispatcher().getProcesses().remove(child);
            if (status != null) {
                status.setInt(0, child.getWaitStatus());
            }
            if (usage != null) {
                usage.setMemory(0, RUSAGE_SIZE, (byte) 0);
            }
            return child.getPid();
        });
    }

    private static final int P_ALL = 0, P_PID = 1, P_PGID = 2;

    /**
     * idtype_t type, id_t id, siginfo_t *info, int options
     */
    private int waitForInfo(Arguments arguments) {
        int type = arguments.getInt(0);
        int id = arguments.getInt(1);
        Pointer info = arguments.getPointer(2);
        int options = arguments.getInt(3);
        log.debug("waitid type={}, id={}, info={}, options=0x{}", type, id, info, Integer.toHexString(options));
        if (options == 0 || (options & ~(WNOHANG | WEXITED | WSTOPPED | WCONTINUED | WNOWAIT)) != 0 || type != P_ALL && (type != P_PID && type != P_PGID || id < 0)) {
            return -UnixEmulator.EINVAL;
        }
        Predicate<GuestProcess> selected = type == P_ALL ? child -> true : type == P_PID ? child -> child.getPid() == id : processIds.isInGroup(id);
        return DarwinSyscallHandler.waitForChild(emulator, selected, (options & WEXITED) != 0, (options & WNOHANG) == 0, child -> {
            if ((options & WNOWAIT) == 0) {
                emulator.getThreadDispatcher().getProcesses().remove(child);
            }
            info.write(0, Signals.createChildInfo(child), 0, Signals.SIGINFO_SIZE);
            return 0;
        });
    }

    /**
     * What is in the crash report on a device.
     *
     * @param index of the namespace in the arguments
     */
    private static String describeReason(Arguments arguments, int index) {
        Pointer payload = arguments.getOptionalPointer(index + 2);
        Pointer text = arguments.getOptionalPointer(index + 4);
        return (text == null ? "none" : text.getString(0)) + ", namespace=" + arguments.getInt(index) + ", code=0x" + Long.toHexString(arguments.getLong(index + 1)) +
                ", payload=" + (payload == null ? "none" : Hex.encodeHexString(payload.getByteArray(0, arguments.getInt(index + 3))));
    }

    /**
     * What a library does when a handler has returned from SIGABRT: no signal is handled then.
     */
    private int terminate(Emulator<?> emulator, Arguments arguments) {
        if (arguments.getInt(0) != emulator.getPid()) {
            return -UnixEmulator.ESRCH;
        }
        handler.end(emulator, Signals.SIGKILL, "The guest ended itself with a reason: " + describeReason(arguments, 1));
        return 0;
    }

    /**
     * @return the negative errno of a call that would run another program
     */
    private int refuse() {
        return handler.isSandboxed() ? -UnixEmulator.EPERM : -UnixEmulator.ENOSYS;
    }

    /**
     * @param index of the path in the arguments
     */
    private int run(int index) {
        return handler.withPath(emulator, DarwinSyscallHandler.AT_FDCWD, index, path -> {
            FileResult<DarwinFileIO> result = handler.lookup(emulator, path);
            if (!result.isSuccess()) {
                return -result.errno;
            }
            if (handler.isDirectory(result.io) || handler.access(emulator, path, DarwinFileIO.X_OK, true) != 0) {
                return -UnixEmulator.EACCES;
            }
            log.warn("The guest wants to run another program, which fails: path={}, LR={}", path, emulator.getContext().getLRPointer());
            return refuse();
        });
    }

    private static final int PT_TRACE_ME = 0;
    private static final int PT_SIGEXC = 12;
    private static final int PT_DENY_ATTACH = 31;

    private int trace(Emulator<?> emulator, Arguments arguments) {
        int request = arguments.getInt(0);
        int pid = arguments.getInt(1);
        log.debug("ptrace request={}, pid={}, LR={}", request, pid, emulator.getContext().getLRPointer());
        switch (request) {
            case PT_TRACE_ME:
            case PT_DENY_ATTACH:
                return 0;
            case PT_SIGEXC: // for a process that is traced
                return -UnixEmulator.EINVAL;
            default:
                return pid <= DarwinSyscall.LAUNCHD_PID || ProcessIds.isSelf(emulator, pid) ? -UnixEmulator.EPERM : -UnixEmulator.ESRCH;
        }
    }

    private static final int MEMORYSTATUS_CMD_GET_PROCESS_IS_FROZEN = 24;

    /**
     * How the kernel saves memory with processes, which is for the system to say. UIKit only asks whether an app was frozen.
     */
    private int controlMemory(Emulator<?> emulator, Arguments arguments) {
        int command = arguments.getInt(0);
        if (command == MEMORYSTATUS_CMD_GET_PROCESS_IS_FROZEN) {
            return 0;
        }
        log.warn("An unknown command of memorystatus_control fails: command={}, pid={}, flags=0x{}, buffer={}, size={}, LR={}", command, arguments.getInt(1),
                Integer.toHexString(arguments.getInt(2)), arguments.getOptionalPointer(3), arguments.getLong(4), emulator.getContext().getLRPointer());
        return -UnixEmulator.EINVAL;
    }

}
