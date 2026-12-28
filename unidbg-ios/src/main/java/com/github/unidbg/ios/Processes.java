package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.ProcessIds;
import com.github.unidbg.unix.syscall.Syscall;
import com.sun.jna.Pointer;
import org.apache.commons.codec.binary.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;

/**
 * The calls for other processes: there are none, and the process has no child either.
 */
final class Processes {

    private static final Logger log = LoggerFactory.getLogger(Processes.class);

    private final DarwinSyscallHandler handler;
    private final Emulator<DarwinFileIO> emulator;

    Processes(DarwinSyscallHandler handler, Emulator<DarwinFileIO> emulator) {
        this.handler = handler;
        this.emulator = emulator;
    }

    void addTo(Map<String, Syscall> calls) {
        for (String suffix : new String[]{"", "_nocancel"}) {
            calls.put("wait4" + suffix, (emulator, arguments) -> arguments.getInt(0) == Integer.MIN_VALUE ? -UnixEmulator.EINVAL : -UnixEmulator.ECHILD);
            calls.put("waitid" + suffix, (emulator, arguments) -> arguments.getInt(3) == 0 ? -UnixEmulator.EINVAL : -UnixEmulator.ECHILD);
        }
        calls.put("vfork", (emulator, arguments) -> handler.fork(emulator));
        calls.put("posix_spawn", (emulator, arguments) -> run(1));
        calls.put("execve", (emulator, arguments) -> run(0));
        calls.put("__mac_execve", (emulator, arguments) -> run(0));
        calls.put("ptrace", this::trace);
        calls.put("abort_with_payload", (emulator, arguments) -> handler.abort(emulator, describeReason(arguments, 0)));
        calls.put("terminate_with_payload", this::terminate);
        calls.put("memorystatus_control", this::controlMemory);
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
        handler.end(emulator, "The guest ended itself with a reason: " + describeReason(arguments, 1));
        return 0;
    }

    /**
     * @return the negative errno of a call that would run another program
     */
    static int refuse(DarwinSyscallHandler handler) {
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
            return refuse(handler);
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
