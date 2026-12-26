package com.github.unidbg.ios;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.LongJumpException;
import com.github.unidbg.StopEmulatorException;
import com.github.unidbg.Svc;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.Cpsr;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.context.Arm64RegisterContext;
import com.github.unidbg.arm.context.EditableArm64RegisterContext;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.DarwinFileSystem;
import com.github.unidbg.file.ios.DarwinInode;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.file.ios.RegularFileIO;
import com.github.unidbg.ios.file.ByteArrayFileIO;
import com.github.unidbg.ios.file.ControlSocket;
import com.github.unidbg.ios.file.DriverFileIO;
import com.github.unidbg.ios.file.SocketIO;
import com.github.unidbg.ios.file.TcpSocket;
import com.github.unidbg.ios.file.UdpSocket;
import com.github.unidbg.ios.mach.Mach;
import com.github.unidbg.ios.mach.MachMessage;
import com.github.unidbg.ios.mach.MachPort;
import com.github.unidbg.ios.mach.MessageCall;
import com.github.unidbg.ios.mach.SemaphorePort;
import com.github.unidbg.ios.mach.TimerPort;
import com.github.unidbg.ios.signal.Signals;
import com.github.unidbg.ios.struct.attr.AttrList;
import com.github.unidbg.ios.struct.kernel.AslServerMessageRequest;
import com.github.unidbg.ios.struct.kernel.ClockGetTimeReply;
import com.github.unidbg.ios.struct.kernel.DyldCacheHeader;
import com.github.unidbg.ios.struct.kernel.HostGetClockServiceReply;
import com.github.unidbg.ios.struct.kernel.HostGetClockServiceRequest;
import com.github.unidbg.ios.struct.kernel.HostInfoReply;
import com.github.unidbg.ios.struct.kernel.HostInfoRequest;
import com.github.unidbg.ios.struct.kernel.IOServiceAddNotificationRequest;
import com.github.unidbg.ios.struct.kernel.IOServiceGetMatchingServiceRequest;
import com.github.unidbg.ios.struct.kernel.MachMsgHeader;
import com.github.unidbg.ios.struct.kernel.MachPortOptions;
import com.github.unidbg.ios.struct.kernel.MachPortReply;
import com.github.unidbg.ios.struct.kernel.MachPortsLookupReply64;
import com.github.unidbg.ios.struct.kernel.MachTimebaseInfo;
import com.github.unidbg.ios.struct.kernel.MachVmMapReply;
import com.github.unidbg.ios.struct.kernel.MachVmMapRequest;
import com.github.unidbg.ios.struct.kernel.MakeMemoryEntryReply;
import com.github.unidbg.ios.struct.kernel.MakeMemoryEntryRequest;
import com.github.unidbg.ios.struct.kernel.NotifyServerCancelReply;
import com.github.unidbg.ios.struct.kernel.NotifyServerCancelRequest;
import com.github.unidbg.ios.struct.kernel.NotifyServerGetStateReply;
import com.github.unidbg.ios.struct.kernel.NotifyServerGetStateRequest;
import com.github.unidbg.ios.struct.kernel.NotifyServerRegisterCheck64Request;
import com.github.unidbg.ios.struct.kernel.NotifyServerRegisterCheckReply;
import com.github.unidbg.ios.struct.kernel.NotifyServerRegisterMachPort64Request;
import com.github.unidbg.ios.struct.kernel.NotifyServerRegisterMachPortReply;
import com.github.unidbg.ios.struct.kernel.NotifyServerRegisterPlain64Request;
import com.github.unidbg.ios.struct.kernel.NotifyServerRegisterPlainReply;
import com.github.unidbg.ios.struct.kernel.ProcBsdShortInfo;
import com.github.unidbg.ios.struct.kernel.Pthread;
import com.github.unidbg.ios.struct.kernel.Pthread64;
import com.github.unidbg.ios.struct.kernel.PurgableControlReply;
import com.github.unidbg.ios.struct.kernel.PurgableControlRequest;
import com.github.unidbg.ios.struct.kernel.RLimit;
import com.github.unidbg.ios.struct.kernel.RUsage64;
import com.github.unidbg.ios.struct.kernel.SemaphoreCreateReply;
import com.github.unidbg.ios.struct.kernel.SemaphoreCreateRequest;
import com.github.unidbg.ios.struct.kernel.SemaphoreDestroyRequest;
import com.github.unidbg.ios.struct.kernel.Stat64;
import com.github.unidbg.ios.struct.kernel.TaskBasicInfoReply64V2;
import com.github.unidbg.ios.struct.kernel.TaskDyldInfoReply;
import com.github.unidbg.ios.struct.kernel.TaskGetExceptionPortsReply;
import com.github.unidbg.ios.struct.kernel.TaskGetExceptionPortsRequest;
import com.github.unidbg.ios.struct.kernel.TaskGetSpecialPortReply;
import com.github.unidbg.ios.struct.kernel.TaskGetSpecialPortRequest;
import com.github.unidbg.ios.struct.kernel.TaskInfoRequest;
import com.github.unidbg.ios.struct.kernel.TaskSetExceptionPortsReply;
import com.github.unidbg.ios.struct.kernel.TaskSetExceptionPortsRequest;
import com.github.unidbg.ios.struct.kernel.TaskThreadsReply64;
import com.github.unidbg.ios.struct.kernel.TaskVmInfoReply64;
import com.github.unidbg.ios.struct.kernel.ThreadBasicInfoReply;
import com.github.unidbg.ios.struct.kernel.ThreadInfoRequest;
import com.github.unidbg.ios.struct.kernel.ThreadStateReply64;
import com.github.unidbg.ios.struct.kernel.ThreadStateRequest;
import com.github.unidbg.ios.struct.kernel.VmCopy64Request;
import com.github.unidbg.ios.struct.kernel.VmCopyReply;
import com.github.unidbg.ios.struct.kernel.VmReadOverwriteReply;
import com.github.unidbg.ios.struct.kernel.VmReadOverwriteRequest;
import com.github.unidbg.ios.struct.kernel.VmRegion64Reply;
import com.github.unidbg.ios.struct.kernel.VmRegion64Request;
import com.github.unidbg.ios.struct.kernel.VmRegionRecurse64Reply;
import com.github.unidbg.ios.struct.kernel.VmRegionRecurse64Request;
import com.github.unidbg.ios.struct.kernel.VmRemapReply;
import com.github.unidbg.ios.struct.kernel.VmRemapRequest;
import com.github.unidbg.ios.struct.sysctl.*;
import com.github.unidbg.ios.thread.SequenceWaiter;
import com.github.unidbg.ios.thread.WorkqueueThread;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.pointer.UnidbgStructure;
import com.github.unidbg.signal.UnixSigSet;
import com.github.unidbg.thread.PopContextException;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadContextSwitchException;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.struct.TimeSpec;
import com.github.unidbg.unix.struct.TimeVal64;
import com.github.unidbg.unix.thread.PollWaiter;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Memory;
import com.sun.jna.Pointer;
import org.apache.commons.codec.binary.Hex;
import org.apache.commons.io.FilenameUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.UnicornConst;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.concurrent.TimeUnit;

import static com.github.unidbg.ios.file.SocketIO.*;

public class ARM64SyscallHandler extends DarwinSyscallHandler {

    private static final Logger log = LoggerFactory.getLogger(ARM64SyscallHandler.class);

    private final SvcMemory svcMemory;

    protected ARM64SyscallHandler(SvcMemory svcMemory) {
        super();

        this.svcMemory = svcMemory;
    }

    @SuppressWarnings("unchecked")
    @Override
    public void hook(Backend backend, int intno, int swi, Object user) {
        Emulator<DarwinFileIO> emulator = (Emulator<DarwinFileIO>) user;
        UnidbgPointer pc = UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_PC);

        if (intno == ARMEmulator.EXCP_BKPT) { // brk
            createBreaker(emulator).brk(pc, pc == null ? swi : (pc.getInt(0) >> 5) & 0xffff);
            return;
        }
        checkSyscall(emulator, backend, intno, pc);

        int NR = backend.reg_read(Arm64Const.UC_ARM64_REG_X16).intValue();
        String syscall = null;
        Throwable exception = null;
        try {
            if (swi == 0 && NR == Svc.POST_CALLBACK_SYSCALL_NUMBER && backend.reg_read(Arm64Const.UC_ARM64_REG_X8).intValue() == 0) { // postCallback
                int number = backend.reg_read(Arm64Const.UC_ARM64_REG_X12).intValue();
                Svc svc = svcMemory.getSvc(number);
                if (svc != null) {
                    svc.handlePostCallback(emulator);
                    return;
                }
                backend.emu_stop();
                throw new IllegalStateException("svc number: " + swi);
            }
            if (swi == 0 && NR == Svc.PRE_CALLBACK_SYSCALL_NUMBER && backend.reg_read(Arm64Const.UC_ARM64_REG_X8).intValue() == 0) { // preCallback
                int number = backend.reg_read(Arm64Const.UC_ARM64_REG_X12).intValue();
                Svc svc = svcMemory.getSvc(number);
                if (svc != null) {
                    svc.handlePreCallback(emulator);
                    return;
                }
                backend.emu_stop();
                throw new IllegalStateException("svc number: " + swi);
            }
            if (swi != DARWIN_SWI_SYSCALL) {
                if (swi == Arm64Svc.SVC_MAX) {
                    throw new PopContextException();
                }
                if (swi == Arm64Svc.SVC_MAX - 1) {
                    throw new ThreadContextSwitchException();
                }
                Svc svc = svcMemory.getSvc(swi);
                if (svc != null) {
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, svc.handle(emulator));
                    return;
                }
                backend.emu_stop();
                throw new BackendException("svc number: " + swi + ", NR=" + NR + ", intno=" + intno);
            }

            if (log.isTraceEnabled()) {
                log.debug("handle syscall NR={}", NR);
                ARM.showRegs64(emulator, null);
            }
            Cpsr.getArm64(backend).setCarry(false);

            boolean isIndirect = NR == 0;
            if (isIndirect) {
                int indirectNR = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).intValue();
                if (!handleIndirect(emulator, indirectNR)) {
                    log.warn("handleInterrupt intno={}, indirectNR={}, svcNumber=0x{}, PC={}", intno, indirectNR, Integer.toHexString(swi), pc);
                    if (log.isDebugEnabled() || LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
                        createBreaker(emulator).debug("Unhandled indirect syscall NR=" + indirectNR + " at " + pc);
                    }
                }
                return;
            }

            if (handleSyscall(emulator, NR)) {
                return;
            }

            switch (NR) {
                case -3:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, mach_absolute_time());
                    return;
                case -10:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _kernelrpc_mach_vm_allocate_trap(emulator));
                    return;
                case -12:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _kernelrpc_mach_vm_deallocate_trap(emulator));
                    return;
                case -14:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _kernelrpc_mach_vm_protect_trap(emulator));
                    return;
                case -15:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _kernelrpc_mach_vm_map_trap(emulator));
                    return;
                case -16:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _kernelrpc_mach_port_allocate_trap(emulator));
                    return;
                case -17:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _kernelrpc_mach_port_destroy_trap(emulator));
                    return;
                case -18:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _kernelrpc_mach_port_deallocate_trap(emulator));
                    return;
                case -19:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _kernelrpc_mach_port_mod_refs_trap(emulator));
                    return;
                case -20:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _kernelrpc_mach_port_move_member_trap(emulator));
                    return;
                case -21:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _kernelrpc_mach_port_insert_right_trap(emulator));
                    return;
                case -22: // _mach_port_insert_member
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _mach_port_insert_member(emulator));
                    return;
                case -23:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _kernelrpc_mach_port_extract_member_trap(emulator));
                    return;
                case -24:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _kernelrpc_mach_port_construct_trap(emulator));
                    return;
                case -25:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _kernelrpc_mach_port_destruct_trap(emulator));
                    return;
                case -26: // mach_port_t mach_reply_port(...)
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, mach_reply_port());
                    return;
                case -27:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, thread_self_trap(emulator));
                    return;
                case -28: // mach_port_name_t task_self_trap(void)
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, task_self_trap());
                    return;
                case -29:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, host_self_trap());
                    return;
                case -31:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, mach_msg_trap(emulator));
                    return;
                case -32:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, mach_msg_overwrite_trap(emulator));
                    return;
                case -33: // _semaphore_signal_trap
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _os_semaphore_signal(emulator));
                    return;
                case -36: // _semaphore_wait_trap
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _semaphore_wait_trap(emulator));
                    return;
                case -38: // semaphore_timedwait_trap
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, semaphore_timedwait_trap(emulator));
                    return;
                case -41: // _xpc_mach_port_guard
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _kernelrpc_mach_port_guard_trap(emulator));
                    return;
                case -42:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _kernelrpc_mach_port_unguard_trap(emulator));
                    return;
                case -47:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, kern_invalid());
                    return;
                case -59: // swtch_pri
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, swtch_pri(emulator));
                    return;
                case -61:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, thread_switch(emulator));
                    return;
                case -89:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _mach_timebase_info(emulator));
                    return;
                case -91: // mk_timer_create
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _mk_timer_create());
                    return;
                case -92: // mk_timer_destroy
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _mk_timer_destroy(emulator));
                    return;
                case -93: // mk_timer_arm
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _mk_timer_arm(emulator));
                    return;
                case -94: // mk_timer_cancel
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _mk_timer_cancel(emulator));
                    return;
                case 1:
                    exit(emulator);
                    return;
                case 2:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, fork(emulator));
                    return;
                case 4:
                    returnResult(emulator, write(emulator, 0));
                    return;
                case 6:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, closeWithOffset(emulator, 0));
                    return;
                case 10:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, unlink(emulator));
                    return;
                case 15:
                    returnResult(emulator, chmod(emulator, false));
                    return;
                case 16:
                    returnResult(emulator, chown(emulator, false));
                    return;
                case 20:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getpid(emulator));
                    return;
                case 24: // getuid
                case 25: // geteuid
                case 43: // getegid
                case 47: // getgid
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                    return;
                case 27:
                case 401: // recvmsg_nocancel
                    returnResult(emulator, recvmsg(emulator));
                    return;
                case 28:
                case 402: // sendmsg_nocancel
                    returnResult(emulator, sendmsg(emulator));
                    return;
                case 29:
                case 403: // recvfrom_nocancel
                    returnResult(emulator, recvfrom(emulator));
                    return;
                case 30:
                case 404: // accept_nocancel
                    returnResult(emulator, accept(emulator));
                    return;
                case 31:
                    returnResult(emulator, getpeername(emulator));
                    return;
                case 32:
                    returnResult(emulator, getsockname(emulator));
                    return;
                case 33:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, access(emulator));
                    return;
                case 34:
                    returnResult(emulator, chflags(emulator, false));
                    return;
                case 35:
                    returnResult(emulator, chflags(emulator, true));
                    return;
                case 37:
                    returnResult(emulator, kill(emulator));
                    return;
                case 39:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getppid());
                    return;
                case 41:
                    returnResult(emulator, dup(emulator));
                    return;
                case 42:
                    int[] fds = pipe();
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, fds[0]);
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X1, fds[1]);
                    return;
                case 46:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sigaction(emulator));
                    return;
                case 48:
                    returnResult(emulator, sigprocmask(emulator));
                    return;
                case 52:
                    returnResult(emulator, sigpending(emulator));
                    return;
                case 53:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sigaltstack(emulator));
                    return;
                case 54:
                    returnResult(emulator, ioctl(emulator));
                    return;
                case 58:
                    returnResult(emulator, readlink(emulator));
                    return;
                case 60:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, umask(emulator));
                    return;
                case 65:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, msync(emulator));
                    return;
                case 73:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, munmap(emulator));
                    return;
                case 74:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, mprotect(emulator));
                    return;
                case 75:
                    syscall = "posix_madvise";
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                    return;
                case 89:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getdtablesize());
                    return;
                case 90:
                    returnResult(emulator, dup2(emulator));
                    return;
                case 92:
                case 406: // fcntl_NOCANCEL
                    returnResult(emulator, fcntl(emulator));
                    return;
                case 93:
                case 407: // select_nocancel
                    returnResult(emulator, select(emulator));
                    return;
                case 95:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, fsync(emulator));
                    return;
                case 97:
                    returnResult(emulator, socket(emulator, 0));
                    return;
                case 98:
                case 409: // connect_nocancel
                    returnResult(emulator, connect(emulator, 0));
                    return;
                case 104:
                    returnResult(emulator, bind(emulator));
                    return;
                case 105:
                    returnResult(emulator, setsockopt(emulator));
                    return;
                case 106:
                    returnResult(emulator, listen(emulator));
                    return;
                case 111:
                case 410: // sigsuspend_nocancel
                    returnResult(emulator, sigsuspend(emulator));
                    return;
                case 116:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, gettimeofday(emulator));
                    return;
                case 117:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getrusage(emulator));
                    return;
                case 118:
                    returnResult(emulator, getsockopt(emulator));
                    return;
                case 120:
                case 411: // readv_nocancel
                    returnResult(emulator, readv(emulator));
                    return;
                case 121:
                case 412: // __writev_nocancel
                    returnResult(emulator, writev(emulator));
                    return;
                case 123:
                    returnResult(emulator, chown(emulator, true));
                    return;
                case 124:
                    returnResult(emulator, chmod(emulator, true));
                    return;
                case 128:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, rename(emulator));
                    return;
                case 131:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, flock(emulator));
                    return;
                case 133:
                case 413: // sendto_nocancel
                    returnResult(emulator, sendto(emulator));
                    return;
                case 134:
                    returnResult(emulator, shutdown(emulator));
                    return;
                case 135:
                    returnResult(emulator, socketpair(emulator));
                    return;
                case 136:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, mkdir(emulator));
                    return;
                case 137:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, rmdir(emulator));
                    return;
                case 138:
                    returnResult(emulator, utimes(emulator, false, 0));
                    return;
                case 139:
                    returnResult(emulator, utimes(emulator, true, 0));
                    return;
                case 153:
                case 414: // pread_nocancel
                    returnResult(emulator, pread(emulator));
                    return;
                case 154:
                case 415: // pwrite_nocancel
                    returnResult(emulator, pwrite(emulator));
                    return;
                case 159:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, unmount(emulator));
                    return;
                case 169:
                case 170: // csops_audittoken, which has the audit token too
                    returnResult(emulator, csops(emulator));
                    return;
                case 194:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getrlimit(emulator));
                    return;
                case 195:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, setrlimit(emulator));
                    return;
                case 197:
                    returnAddress(emulator, mmap(emulator));
                    return;
                case 199:
                    lseek(emulator);
                    return;
                case 200:
                    returnResult(emulator, truncate(emulator));
                    return;
                case 201:
                    returnResult(emulator, ftruncate(emulator));
                    return;
                case 202:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sysctl(emulator, 0));
                    return;
                case 216:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, open_dprotected_np(emulator));
                    return;
                case 220:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getattrlist(emulator));
                    return;
                case 221:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, setattrlist(emulator));
                    return;
                case 229:
                    returnResult(emulator, fsetattrlist(emulator));
                    return;
                case 230:
                case 417: // poll_nocancel
                    returnResult(emulator, poll(emulator));
                    return;
                case 234:
                    returnResult(emulator, getxattr(emulator, false));
                    return;
                case 235:
                    returnResult(emulator, getxattr(emulator, true));
                    return;
                case 236:
                    returnResult(emulator, setxattr(emulator, false));
                    return;
                case 237:
                    returnResult(emulator, setxattr(emulator, true));
                    return;
                case 238:
                    returnResult(emulator, removexattr(emulator, false));
                    return;
                case 239:
                    returnResult(emulator, removexattr(emulator, true));
                    return;
                case 240:
                    returnResult(emulator, listxattr(emulator, false));
                    return;
                case 241:
                    returnResult(emulator, listxattr(emulator, true));
                    return;
                case 266:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, shm_open(emulator));
                    return;
                case 282:
                    returnResult(emulator, chmodx_np(emulator, false));
                    return;
                case 283:
                    returnResult(emulator, chmodx_np(emulator, true));
                    return;
                case 286:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, pthread_getugid_np(emulator));
                    return;
                case 294:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, shared_region_check_np(emulator));
                    return;
                case 301:
                    returnResult(emulator, psynch_mutexwait(emulator));
                    return;
                case 302:
                    returnResult(emulator, psynch_mutexdrop(emulator));
                    return;
                case 303:
                    returnResult(emulator, psynch_cvbroad(emulator));
                    return;
                case 304:
                    returnResult(emulator, psynch_cvsignal(emulator));
                    return;
                case 305:
                    returnResult(emulator, psynch_cvwait(emulator));
                    return;
                case 306:
                    returnResult(emulator, psynch_rw_lock(emulator, false));
                    return;
                case 307:
                    returnResult(emulator, psynch_rw_lock(emulator, true));
                    return;
                case 308:
                    returnResult(emulator, psynch_rw_unlock(emulator));
                    return;
                case 327:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, issetugid());
                    return;
                case 328:
                    returnResult(emulator, pthread_kill(emulator));
                    return;
                case 329:
                    returnResult(emulator, pthread_sigmask(emulator));
                    return;
                case 330:
                case 422: // sigwait_nocancel
                    returnResult(emulator, sigwait(emulator));
                    return;
                case 331:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, disable_threadsignal(emulator));
                    return;
                case 333:
                    returnResult(emulator, pthread_canceled(emulator));
                    return;
                case 334:
                    returnResult(emulator, semwait_signal(emulator));
                    return;
                case 336:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, proc_info(emulator, 0));
                    return;
                case 338:
                    returnResult(emulator, stat64(emulator, 0));
                    return;
                case 339:
                    returnResult(emulator, fstat(emulator));
                    return;
                case 340:
                    returnResult(emulator, lstat(emulator, 0));
                    return;
                case 341:
                    returnResult(emulator, withoutAcl(emulator, stat64(emulator, 0)));
                    return;
                case 342:
                    returnResult(emulator, withoutAcl(emulator, lstat(emulator, 0)));
                    return;
                case 343:
                    returnResult(emulator, withoutAcl(emulator, fstat(emulator)));
                    return;
                case 344:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getdirentries64(emulator, 0));
                    return;
                case 345:
                    returnResult(emulator, statfs64(emulator));
                    return;
                case 346:
                    returnResult(emulator, fstatfs64(emulator));
                    return;
                case 347:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getfsstat64(emulator, 0));
                    return;
                case 357:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getaudit_addr(emulator));
                    return;
                case 360:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, bsdthread_create(emulator));
                    return;
                case 361:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, bsdthread_terminate(emulator));
                    return;
                case 362:
                    returnResult(emulator, kqueue(emulator));
                    return;
                case 363:
                    returnResult(emulator, kevent(emulator, false));
                    return;
                case 366:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, bsdthread_register(emulator));
                    return;
                case 367:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _workq_open(emulator));
                    return;
                case 368:
                    _workq_kernreturn(emulator);
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                    return;
                case 369:
                    returnResult(emulator, kevent(emulator, true));
                    return;
                case 372:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, thread_selfid(emulator));
                    return;
                case 381:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sandbox_ms(emulator));
                    return;
                case 3:
                case 396:
                    returnResult(emulator, read_NOCANCEL(emulator, 0));
                    return;
                case 397:
                    returnResult(emulator, write_NOCANCEL(emulator));
                    return;
                case 5:
                case 398:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, open_NOCANCEL(emulator, 0));
                    return;
                case 399:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, close_NOCANCEL(emulator));
                    return;
                case 423:
                    returnResult(emulator, semwait_signal(emulator));
                    return;
                case 428:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, audit_session_self());
                    return;
                case 443:
                    returnResult(emulator, guarded_kqueue_np(emulator));
                    return;
                case 482: // thread_selfusage
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, emulator.getThreadDispatcher().getRunNanos(emulator.get(Task.TASK_KEY)));
                    return;
                case 515:
                    returnResult(emulator, ulock_wait(emulator));
                    return;
                case 516:
                    returnResult(emulator, ulock_wake(emulator));
                    return;
                case 0x80000000:
                    NR = backend.reg_read(Arm64Const.UC_ARM64_REG_X3).intValue();
                    if (handleMachineDependentSyscall(emulator, NR)) {
                        return;
                    }
                default:
                    break;
            }
        } catch (StopEmulatorException e) {
            backend.emu_stop();
            return;
        } catch (LongJumpException e) {
            backend.emu_stop();
            throw e;
        } catch (Throwable e) {
            backend.emu_stop();
            exception = e;
        }

        log.warn("handleInterrupt intno={}, NR={}, svcNumber=0x{}, PC={}, syscall={}", intno, NR, Integer.toHexString(swi), pc, syscall, exception);
        if (log.isDebugEnabled() || LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
            createBreaker(emulator).debug("Unhandled syscall NR=" + NR + " (" + syscall + ") at " + pc);
        }

        if (exception instanceof RuntimeException) {
            throw (RuntimeException) exception;
        }
    }

    /**
     * For stat, lstat and fstat with a buffer for the access control list: no file has one.
     */
    private static int withoutAcl(Emulator<?> emulator, int ret) {
        if (ret == 0) {
            emulator.getContext().getPointerArg(3).setLong(0, 0); // fsacl_size
        }
        return ret;
    }

    private long kern_invalid() {
        return Mach.KERN_INVALID_ARGUMENT;
    }

    private static final int RUSAGE_SELF = 0;

    private long getrusage(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int who = context.getIntArg(0);
        Pointer r_usage = context.getPointerArg(1);
        RUsage64 usage64 = new RUsage64(r_usage);
        long micros = who == RUSAGE_SELF ? TimeUnit.NANOSECONDS.toMicros(emulator.getThreadDispatcher().getRunNanos()) : 0;
        usage64.ru_utime.tv_sec = micros / 1000000;
        usage64.ru_utime.tv_usec = micros % 1000000;
        usage64.pack();
        if (log.isDebugEnabled()) {
            log.debug("getrusage who={}, r_usage={}, usage64={}", who, r_usage, usage64);
        }
        return 0;
    }

    private int unmount(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer target = context.getPointerArg(0);
        int flags = context.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("unmount target={}, flags=0x{}", target.getString(0), Integer.toHexString(flags));
        }
        return 0;
    }

    private UnidbgPointer shared_region;

    private int shared_region_check_np(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer start_address = context.getPointerArg(0);
        if (shared_region == null) {
            shared_region = emulator.getMemory().mmap(emulator.getPageSize(), UnicornConst.UC_PROT_READ);
            DyldCacheHeader dyldCacheHeader = new DyldCacheHeader(shared_region);
            dyldCacheHeader.pack();
        }
        if (log.isDebugEnabled()) {
            log.debug("shared_region_check_np start_address={}, LR={}", start_address, context.getLRPointer());
        }
        start_address.setPointer(0, shared_region);
        return 0;
    }

    private int getdtablesize() {
        return 0x1000;
    }

    // see https://fergofrog.com/code/cbowser/xnu/BUILD/obj/EXPORT_HDRS/osfmk/kern/cs_blobs.h.html#_M/CS_VALID
    private static final int CS_OPS_STATUS = 0; /* return status */
    private static final int CS_GET_TASK_ALLOW = 0x00000004; /* has get-task-allow entitlement */
    private static final int CS_INSTALLER = 0x00000008; /* has installer entitlement */
    private static final int CS_HARD = 0x0000100; /* don't load invalid pages */
    private static final int CS_RESTRICT = 0x0000800; /* tell dyld to treat restricted */
    private static final int CS_ENFORCEMENT = 0x0001000; /* require enforcement */
    private static final int CS_REQUIRE_LV = 0x0002000; /* require library validation */
    private static final int CS_ENTITLEMENTS_VALIDATED = 0x0004000; /* code signature permits restricted entitlements */
    private static final int CS_DYLD_PLATFORM = 0x2000000; /* dyld used to load this is a platform binary */
    private static final int CS_PLATFORM_BINARY = 0x4000000; /* this is a platform binary */
    private static final int CS_DEBUGGED = 0x10000000; /* process is currently or has previously been debugged and allowed to run with invalid pages */
    private static final int CS_SIGNED = 0x20000000; /* process has a signature (may have gone invalid) */

    private static final int CS_OPS_CDHASH = 5; /* get code directory hash */
    private static final int CS_OPS_ENTITLEMENTS_BLOB = 7; /* get entitlements blob */

    private int csops(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int pid = context.getIntArg(0);
        int op = context.getIntArg(1);
        Pointer addr = context.getPointerArg(2);
        int length = context.getIntArg(3);
        if (log.isDebugEnabled()) {
            log.debug("csops pid={}, op={}, addr={}, length={}", pid, op, addr, length);
        }
        if (op == CS_OPS_STATUS) {
            addr.setInt(0, CS_HARD | CS_RESTRICT | CS_ENFORCEMENT | CS_REQUIRE_LV | CS_ENTITLEMENTS_VALIDATED | CS_DYLD_PLATFORM | CS_PLATFORM_BINARY | CS_SIGNED);
            return 0;
        } else if (op == CS_OPS_CDHASH) {
            byte[] cdhash = new byte[length];
            for (int i = 0; i < length; i++) {
                cdhash[i] = (byte) (i + 0x10);
            }
            addr.write(0, cdhash, 0, length);
            return 0;
        } else if (op == CS_OPS_ENTITLEMENTS_BLOB) {
            return copyEntitlements(getEntitlements(emulator), addr, length);
        } else {
            log.info("csops pid={}, op={}, addr={}, length={}", pid, op, addr, length);
            Logger log = LoggerFactory.getLogger(AbstractEmulator.class);
            if (log.isDebugEnabled()) {
                emulator.attach().debug("csops pid=" + pid + ", op=" + op);
            }
            return -UnixEmulator.EINVAL;
        }
    }

    private static final int CS_MAGIC_EMBEDDED_ENTITLEMENTS = 0xfade7171;
    private static final int BLOB_HEADER_SIZE = 8; // magic and length, both big endian

    /**
     * A buffer that is too small gets a header that only has the length.
     */
    private static int copyEntitlements(byte[] entitlements, Pointer addr, int size) {
        if (size < BLOB_HEADER_SIZE) {
            return -UnixEmulator.ERANGE;
        }
        ByteBuffer blob = ByteBuffer.allocate(BLOB_HEADER_SIZE + (entitlements == null ? 0 : entitlements.length));
        if (entitlements != null) {
            blob.putInt(CS_MAGIC_EMBEDDED_ENTITLEMENTS).putInt(blob.capacity()).put(entitlements);
        }
        boolean fits = size >= blob.capacity();
        if (!fits) {
            blob.putInt(0, 0);
        }
        addr.write(0, blob.array(), 0, fits ? blob.capacity() : BLOB_HEADER_SIZE);
        return fits ? 0 : -UnixEmulator.ERANGE;
    }

    private long msync(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer addr = context.getPointerArg(0);
        int len = context.getIntArg(1);
        int flags = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("msync addr={}, len={}, flags=0x{}", addr, len, Integer.toHexString(flags));
        }
        return 0;
    }

    private boolean handleMachineDependentSyscall(Emulator<?> emulator, int NR) {
        Backend backend = emulator.getBackend();
        switch (NR) {
            case 0:
                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sys_icache_invalidate(emulator));
                return true;
            case 1:
                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sys_dcache_flush(emulator));
                return true;
            case 2:
                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, pthread_set_self(emulator));
                return true;
        }
        return false;
    }

    private long sys_dcache_flush(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer address = context.getPointerArg(0);
        long size = context.getLongArg(1);
        if (log.isDebugEnabled()) {
            log.debug("sys_dcache_flush address={}, size={}", address, size);
        }
        return 0;
    }

    private long sys_icache_invalidate(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer address = context.getPointerArg(0);
        long size = context.getLongArg(1);
        if (log.isDebugEnabled()) {
            log.debug("sys_icache_invalidate address={}, size={}", address, size);
        }
        return 0;
    }

    private int _mach_port_insert_member(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int task = context.getIntArg(0);
        int name = context.getIntArg(1);
        int pset = context.getIntArg(2);
        int result = isTask(task) ? ports.insertMember(name, pset) : Mach.MACH_SEND_INVALID_DEST;
        if (log.isDebugEnabled()) {
            log.debug("_mach_port_insert_member task=0x{}, name=0x{}, pset=0x{}, result={}", Integer.toHexString(task), Integer.toHexString(name), Integer.toHexString(pset), result);
        }
        if (verbose) {
            System.out.printf("mach_port_insert_member 0x%x with pset=0x%x from %s%n", name, pset, emulator.getContext().getLRPointer());
        }
        return result;
    }

    /**
     * @return whether a trap for a port is for the process itself. For another one the library sends a message then.
     */
    private boolean isTask(int name) {
        return ports.getPort(name) == taskPort;
    }

    private int _kernelrpc_mach_port_extract_member_trap(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int task = context.getIntArg(0);
        int name = context.getIntArg(1);
        int pset = context.getIntArg(2);
        int result = isTask(task) ? ports.extractMember(name, pset) : Mach.MACH_SEND_INVALID_DEST;
        if (log.isDebugEnabled()) {
            log.debug("_kernelrpc_mach_port_extract_member_trap task=0x{}, name=0x{}, pset=0x{}, result={}", Integer.toHexString(task), Integer.toHexString(name), Integer.toHexString(pset), result);
        }
        return result;
    }

    private int _kernelrpc_mach_port_move_member_trap(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int task = context.getIntArg(0);
        int member = context.getIntArg(1);
        int after = context.getIntArg(2);
        int result = isTask(task) ? ports.moveMember(member, after) : Mach.MACH_SEND_INVALID_DEST;
        if (log.isDebugEnabled()) {
            log.debug("_kernelrpc_mach_port_move_member_trap task=0x{}, member=0x{}, after=0x{}, result={}", Integer.toHexString(task), Integer.toHexString(member), Integer.toHexString(after), result);
        }
        return result;
    }

    private int _kernelrpc_mach_port_destruct_trap(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int task = context.getIntArg(0);
        int name = context.getIntArg(1);
        int srdelta = context.getIntArg(2);
        long guard = context.getLongArg(3);
        int result = isTask(task) ? ports.destruct(name, srdelta, guard) : Mach.MACH_SEND_INVALID_DEST;
        if (log.isDebugEnabled()) {
            log.debug("_kernelrpc_mach_port_destruct_trap task=0x{}, name=0x{}, srdelta={}, guard=0x{}, result={}", Integer.toHexString(task), Integer.toHexString(name), srdelta, Long.toHexString(guard), result);
        }
        return result;
    }

    private int _mk_timer_create() {
        int name = ports.createTimer(this::mach_absolute_time);
        log.debug("_mk_timer_create name=0x{}", Integer.toHexString(name));
        return name;
    }

    /**
     * @return a KERN_*, KERN_SUCCESS only for the port of a timer
     */
    private int checkTimer(int name) {
        int result = ports.checkReceive(name);
        return result == Mach.KERN_SUCCESS && !(ports.getPort(name) instanceof TimerPort) ? Mach.KERN_INVALID_ARGUMENT : result;
    }

    private int _mk_timer_destroy(Emulator<?> emulator) {
        int name = emulator.getContext().getIntArg(0);
        int result = checkTimer(name);
        log.debug("_mk_timer_destroy name=0x{}, result={}", Integer.toHexString(name), result);
        return result == Mach.KERN_SUCCESS ? ports.destroy(name) : result;
    }

    private int _mk_timer_arm(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int name = context.getIntArg(0);
        long time = context.getLongArg(1);
        int result = checkTimer(name);
        log.debug("_mk_timer_arm name=0x{}, time={}, result={}", Integer.toHexString(name), time, result);
        if (result == Mach.KERN_SUCCESS) {
            ((TimerPort) ports.getPort(name)).arm(time);
        }
        return result;
    }

    private int _mk_timer_cancel(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int name = context.getIntArg(0);
        Pointer result_time = context.getPointerArg(1);
        int result = checkTimer(name);
        log.debug("_mk_timer_cancel name=0x{}, result_time={}, result={}", Integer.toHexString(name), result_time, result);
        if (result == Mach.KERN_SUCCESS) {
            long time = ((TimerPort) ports.getPort(name)).cancel();
            if (result_time != null) {
                result_time.setLong(0, time);
            }
        }
        return result;
    }

    protected boolean handleIndirect(Emulator<DarwinFileIO> emulator, int indirectNR) {
        Backend backend = emulator.getBackend();
        switch (indirectNR) {
            case 3:
                returnResult(emulator, read_NOCANCEL(emulator, 1));
                return true;
            case 4:
                returnResult(emulator, write(emulator, 1));
                return true;
            case 5:
                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, open_NOCANCEL(emulator, 1));
                return true;
            case 6:
                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, closeWithOffset(emulator, 1));
                return true;
            case 20:
                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getpid(emulator));
                return true;
            case 39:
                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getppid());
                return true;
            case 97:
                returnResult(emulator, socket(emulator, 1));
                return true;
            case 98:
                returnResult(emulator, connect(emulator, 1));
                return true;
            case 138:
                returnResult(emulator, utimes(emulator, false, 1));
                return true;
            case 190:
            case 340:
                returnResult(emulator, lstat(emulator, 1));
                return true;
            case 202:
                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sysctl(emulator, 1));
                return true;
            case 336:
                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, proc_info(emulator, 1));
                return true;
            case 338:
                returnResult(emulator, stat64(emulator, 1));
                return true;
            case 344:
                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getdirentries64(emulator, 1));
                return true;
            case 347:
                backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getfsstat64(emulator, 1));
                return true;
        }
        return false;
    }

    private int _kernelrpc_mach_port_guard_trap(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int task = context.getIntArg(0);
        int name = context.getIntArg(1);
        long guard = context.getLongArg(2);
        int strict = context.getIntArg(3);
        int result = isTask(task) ? ports.guard(name, guard, strict != 0) : Mach.MACH_SEND_INVALID_DEST;
        log.debug("_kernelrpc_mach_port_guard_trap task=0x{}, name=0x{}, guard=0x{}, strict={}, result={}", Integer.toHexString(task), Integer.toHexString(name), Long.toHexString(guard), strict, result);
        return result;
    }

    private int _kernelrpc_mach_port_unguard_trap(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int task = context.getIntArg(0);
        int name = context.getIntArg(1);
        long guard = context.getLongArg(2);
        int result = isTask(task) ? ports.unguard(name, guard) : Mach.MACH_SEND_INVALID_DEST;
        log.debug("_kernelrpc_mach_port_unguard_trap task=0x{}, name=0x{}, guard=0x{}, result={}", Integer.toHexString(task), Integer.toHexString(name), Long.toHexString(guard), result);
        return result;
    }

    private int _os_semaphore_signal(Emulator<?> emulator) {
        int semaphore = emulator.getContext().getIntArg(0);
        int result = signalSemaphore(semaphore);
        if (log.isDebugEnabled()) {
            log.debug("_os_semaphore_signal semaphore=0x{}, result={}", Integer.toHexString(semaphore), result);
        }
        Logger log = ARM64SyscallHandler.log;
        if (!log.isDebugEnabled()) {
            log = LoggerFactory.getLogger(AbstractEmulator.class);
        }
        if (log.isDebugEnabled()) {
            createBreaker(emulator).debug("_os_semaphore_signal");
        }
        return result;
    }

    private int _kernelrpc_mach_port_allocate_trap(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int task = context.getIntArg(0);
        int right = context.getIntArg(1);
        Pointer name = context.getPointerArg(2);
        if (!isTask(task)) {
            return Mach.MACH_SEND_INVALID_DEST;
        }
        int port = ports.allocate(right);
        if (log.isDebugEnabled()) {
            log.debug("_kernelrpc_mach_port_allocate_trap right={}, name={}, port=0x{}", right, name, Integer.toHexString(port));
        }
        if (verbose) {
            System.out.printf("mach_port_allocate 0x%x with right=0x%x from %s%n", port, right, emulator.getContext().getLRPointer());
        }
        return returnName(port, name);
    }

    /**
     * @param port MACH_PORT_NULL when an argument was not valid
     */
    private static int returnName(int port, Pointer name) {
        if (port == Mach.MACH_PORT_NULL) {
            return Mach.KERN_INVALID_VALUE;
        }
        name.setInt(0, port);
        return Mach.KERN_SUCCESS;
    }

    private int _kernelrpc_mach_port_destroy_trap(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int task = context.getIntArg(0);
        int name = context.getIntArg(1);
        int result = isTask(task) ? ports.destroy(name) : Mach.MACH_SEND_INVALID_DEST;
        log.debug("_kernelrpc_mach_port_destroy_trap task=0x{}, name=0x{}, result={}", Integer.toHexString(task), Integer.toHexString(name), result);
        return result;
    }

    private int pthread_set_self(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer self = context.getPointerArg(0);
        Pthread pthread = new Pthread64(self.getPointer(0));
        pthread.unpack();
        UnidbgPointer tsd = pthread.getTSD();
        emulator.getBackend().reg_write(Arm64Const.UC_ARM64_REG_TPIDRRO_EL0, tsd.peer);
        MachOLoader loader = (MachOLoader) emulator.getMemory();
        loader.setErrnoPointer(pthread.getErrno());

        if (log.isDebugEnabled()) {
            String threadName = pthread.getName();
            log.debug("pthread_set_self={}, pthread={}, threadName={}, LR={}", self, pthread, threadName, emulator.getContext().getLRPointer());
        }
        return 0;
    }

    private int _mach_timebase_info(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer pointer = context.getPointerArg(0);
        MachTimebaseInfo info = new MachTimebaseInfo(pointer);
        info.denom = 1;
        info.numer = 1;
        info.pack();
        if (log.isDebugEnabled()) {
            log.debug("_mach_timebase_info info={}, LR={}", info, context.getLRPointer());
        }
        return 0;
    }

    private final ThreadLocks locks = new ThreadLocks();

    /**
     * Has the thread wait, unless it has been granted already what it waits for.
     */
    private static int waitForGrant(Emulator<?> emulator, SequenceWaiter waiter) {
        return waiter.isGranted() ? waiter.getResult() : waitFor(emulator, waiter);
    }

    /**
     * Without threads that take turns none can give the lock away, so it is taken.
     */
    private static int takeWithoutWaiting(Emulator<?> emulator, String call, Pointer lock) {
        log.warn("{} takes {} that another thread has: no other thread runs meanwhile, LR={}", call, lock, emulator.getContext().getLRPointer());
        return 0;
    }

    /**
     * Waits for a contended mutex: its count of requests with the own one, and how many of them are done.
     */
    private int psynch_mutexwait(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        UnidbgPointer mutex = context.getPointerArg(0);
        int mgen = context.getIntArg(1);
        int flags = context.getIntArg(4);
        if (log.isDebugEnabled()) {
            log.debug("psynch_mutexwait mutex={}, mgen=0x{}, ugen=0x{}, tid={}, flags=0x{}, LR={}", mutex, Integer.toHexString(mgen), Integer.toHexString(context.getIntArg(2)), context.getLongArg(3), Integer.toHexString(flags), context.getLRPointer());
        }
        if (!canWait(emulator)) {
            return takeWithoutWaiting(emulator, "psynch_mutexwait", mutex);
        }
        return waitForGrant(emulator, locks.waitForMutex(mutex.peer, mgen, flags, getLockOwner(emulator)));
    }

    /**
     * Gives a mutex away that others wait for.
     */
    private int psynch_mutexdrop(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        UnidbgPointer mutex = context.getPointerArg(0);
        int ugen = context.getIntArg(2);
        int flags = context.getIntArg(4);
        if (log.isDebugEnabled()) {
            log.debug("psynch_mutexdrop mutex={}, mgen=0x{}, ugen=0x{}, tid={}, flags=0x{}, LR={}", mutex, Integer.toHexString(context.getIntArg(1)), Integer.toHexString(ugen), context.getLongArg(3), Integer.toHexString(flags), context.getLRPointer());
        }
        if (canWait(emulator)) {
            locks.dropMutex(mutex.peer, ugen, flags);
        }
        return 0;
    }

    private int psynch_cvbroad(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        UnidbgPointer cond = context.getPointerArg(0);
        long cvlsgen = context.getLongArg(1);
        if (log.isDebugEnabled()) {
            log.debug("psynch_cvbroad cond={}, cvlsgen=0x{}, cvudgen=0x{}, LR={}", cond, Long.toHexString(cvlsgen), Long.toHexString(context.getLongArg(2)), context.getLRPointer());
        }
        locks.broadcastCondition(cond.peer, (int) cvlsgen, (int) (cvlsgen >>> 32));
        return 0;
    }

    private int psynch_cvsignal(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        UnidbgPointer cond = context.getPointerArg(0);
        long cvlsgen = context.getLongArg(1);
        int threadPort = context.getIntArg(3);
        if (log.isDebugEnabled()) {
            log.debug("psynch_cvsignal cond={}, cvlsgen=0x{}, cvugen=0x{}, threadPort=0x{}, LR={}", cond, Long.toHexString(cvlsgen), Integer.toHexString(context.getIntArg(2)), Integer.toHexString(threadPort), context.getLRPointer());
        }
        locks.signalCondition(cond.peer, (int) cvlsgen, (int) (cvlsgen >>> 32), threadPort);
        return 0;
    }

    /**
     * Waits for a condition variable, and gives its mutex away before that when others wait for it.
     */
    private int psynch_cvwait(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        UnidbgPointer cond = context.getPointerArg(0);
        long cvlsgen = context.getLongArg(1);
        UnidbgPointer mutex = context.getPointerArg(3);
        long mugen = context.getLongArg(4);
        int flags = context.getIntArg(5);
        long sec = context.getLongArg(6);
        int nsec = context.getIntArg(7);
        if (log.isDebugEnabled()) {
            log.debug("psynch_cvwait cond={}, cvlsgen=0x{}, cvugen=0x{}, mutex={}, mugen=0x{}, flags=0x{}, sec={}, nsec={}, LR={}", cond, Long.toHexString(cvlsgen), Integer.toHexString(context.getIntArg(2)),
                    mutex, Long.toHexString(mugen), Integer.toHexString(flags), sec, nsec, context.getLRPointer());
        }
        if (!canWait(emulator)) {
            log.warn("psynch_cvwait does not wait for {}: no other thread runs meanwhile, LR={}", cond, context.getLRPointer());
            return -UnixEmulator.EINTR;
        }
        if (mutex != null) {
            locks.dropMutex(mutex.peer, (int) (mugen >>> 32), flags);
        }
        return waitForGrant(emulator, locks.waitForCondition(cond.peer, (int) cvlsgen, (int) (cvlsgen >>> 32), getLockOwner(emulator), TimeUnit.SECONDS.toNanos(sec) + nsec));
    }

    private int psynch_rw_lock(Emulator<?> emulator, boolean write) {
        RegisterContext context = emulator.getContext();
        UnidbgPointer rwlock = context.getPointerArg(0);
        int lgen = context.getIntArg(1);
        int sgen = context.getIntArg(3);
        String call = write ? "psynch_rw_wrlock" : "psynch_rw_rdlock";
        if (log.isDebugEnabled()) {
            log.debug("{} rwlock={}, lgen=0x{}, ugen=0x{}, sgen=0x{}, LR={}", call, rwlock, Integer.toHexString(lgen), Integer.toHexString(context.getIntArg(2)), Integer.toHexString(sgen), context.getLRPointer());
        }
        if (!canWait(emulator)) {
            return takeWithoutWaiting(emulator, call, rwlock);
        }
        return waitForGrant(emulator, locks.waitForReadWriteLock(rwlock.peer, write, lgen, sgen, getLockOwner(emulator)));
    }

    private int psynch_rw_unlock(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        UnidbgPointer rwlock = context.getPointerArg(0);
        int lgen = context.getIntArg(1);
        int ugen = context.getIntArg(2);
        int sgen = context.getIntArg(3);
        if (log.isDebugEnabled()) {
            log.debug("psynch_rw_unlock rwlock={}, lgen=0x{}, ugen=0x{}, sgen=0x{}, LR={}", rwlock, Integer.toHexString(lgen), Integer.toHexString(ugen), Integer.toHexString(sgen), context.getLRPointer());
        }
        if (canWait(emulator)) {
            locks.unlockReadWriteLock(rwlock.peer, lgen, ugen, sgen);
        }
        return 0;
    }

    private static final int UL_COMPARE_AND_WAIT = 1;
    private static final int UL_COMPARE_AND_WAIT64 = 5;
    private static final int ULF_WAKE_ALL = 0x100;

    /**
     * Waits while a word has a value, until it is woken.
     */
    private int ulock_wait(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int operation = context.getIntArg(0);
        UnidbgPointer address = context.getPointerArg(1);
        long value = context.getLongArg(2);
        int micros = context.getIntArg(3);
        if (log.isDebugEnabled()) {
            log.debug("ulock_wait operation=0x{}, address={}, value=0x{}, micros={}, LR={}", Integer.toHexString(operation), address, Long.toHexString(value), micros, context.getLRPointer());
        }
        boolean same;
        switch (operation) {
            case UL_COMPARE_AND_WAIT:
                same = address.getInt(0) == (int) value;
                break;
            case UL_COMPARE_AND_WAIT64:
                same = address.getLong(0) == value;
                break;
            default:
                throw new UnsupportedOperationException("ulock_wait operation=0x" + Integer.toHexString(operation) + ", address=" + address + ", value=0x" + Long.toHexString(value) + ", micros=" + micros);
        }
        if (!same) {
            return 0;
        }
        if (!canWait(emulator)) {
            log.warn("ulock_wait does not wait for {}: no other thread runs meanwhile, LR={}", address, context.getLRPointer());
            return -UnixEmulator.EINTR;
        }
        return waitForGrant(emulator, locks.waitForWord(address.peer, getLockOwner(emulator), TimeUnit.MICROSECONDS.toNanos(Integer.toUnsignedLong(micros))));
    }

    private int ulock_wake(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int operation = context.getIntArg(0);
        UnidbgPointer address = context.getPointerArg(1);
        if (log.isDebugEnabled()) {
            log.debug("ulock_wake operation=0x{}, address={}, value=0x{}, LR={}", Integer.toHexString(operation), address, Long.toHexString(context.getLongArg(2)), context.getLRPointer());
        }
        switch (operation & ~ULF_WAKE_ALL) {
            case UL_COMPARE_AND_WAIT:
            case UL_COMPARE_AND_WAIT64:
                return locks.wakeForWord(address.peer, (operation & ULF_WAKE_ALL) != 0) ? 0 : -UnixEmulator.ENOENT;
            default:
                throw new UnsupportedOperationException("ulock_wake operation=0x" + Integer.toHexString(operation) + ", address=" + address);
        }
    }

    private int shm_open(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer pointer = context.getPointerArg(0);
        int oflags = context.getIntArg(1);
        int mode = context.getIntArg(2);
        String name = pointer.getString(0);
        if (log.isDebugEnabled()) {
            log.debug("shm_open name={}, oflags=0x{}, mode={}", name, Integer.toHexString(oflags), Integer.toHexString(mode));
        }
        emulator.getMemory().setErrno(UnixEmulator.EACCES);
        return -1;
    }

    private int pthread_getugid_np(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer uid = context.getPointerArg(0);
        Pointer gid = context.getPointerArg(1);
        if (log.isDebugEnabled()) {
            log.debug("pthread_getugid_np uid={}, gid={}", uid, gid);
        }
        uid.setInt(0, 0);
        gid.setInt(0, 0);
        return 0;
    }

    private int closeWithOffset(Emulator<?> emulator, int offset) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(offset);
        if (log.isDebugEnabled()) {
            log.debug("close fd={}, LR={}", fd, context.getLRPointer());
        }

        return close(emulator, fd);
    }

    private void lseek(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        long offset = context.getLongArg(1);
        int whence = context.getIntArg(2);
        DarwinFileIO file = fdMap.get(fd);
        long pos = file == null ? -UnixEmulator.EBADF : file.lseek(offset, whence);
        if (pos >= 0 && file instanceof RegularFileIO) {
            file.getInode(emulator).post(DarwinInode.NOTE_NONE); // there may be something to read now
        }
        if (log.isDebugEnabled()) {
            log.debug("lseek fd={}, offset={}, whence={}, pos={}", fd, offset, whence, pos);
        }
        if (pos < 0) {
            returnResult(emulator, (int) pos);
        } else {
            emulator.getBackend().reg_write(Arm64Const.UC_ARM64_REG_X0, pos);
        }
    }

    private int ftruncate(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return ftruncate(emulator, context.getIntArg(0), context.getLongArg(1));
    }

    private int truncate(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        return truncate(emulator, context.getPointerArg(0).getString(0), context.getLongArg(1));
    }

    private int pread(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return pread(emulator, context.getIntArg(0), context.getPointerArg(1), context.getIntArg(2), context.getLongArg(3));
    }

    private int pwrite(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return pwrite(emulator, context.getIntArg(0), context.getPointerArg(1), context.getIntArg(2), context.getLongArg(3));
    }

    private int getdirentries64(Emulator<?> emulator, int index) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(index);
        UnidbgPointer buf = context.getPointerArg(index + 1);
        int bufSize = context.getIntArg(index + 2);
        Pointer basep = context.getPointerArg(index + 3);

        DarwinFileIO io = fdMap.get(fd);
        if (log.isDebugEnabled()) {
            log.debug("getdirentries64 fd={}, buf={}, bufSize={}, basep={}, io={}, LR={}", fd, buf, bufSize, basep, io, context.getLRPointer());
        }

        if (io == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        } else {
            buf.setSize(bufSize);
            return io.getdirentries64(buf, bufSize);
        }
    }

    private long flock(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        int operation = context.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("flock fd={}, operation={}", fd, operation);
        }
        return 0;
    }


    private int stat64(Emulator<DarwinFileIO> emulator, int offset) {
        RegisterContext context = emulator.getContext();
        Pointer pathname = context.getPointerArg(offset);
        Pointer statbuf = context.getPointerArg(offset + 1);
        String path = FilenameUtils.normalize(pathname.getString(0), true);
        if (log.isDebugEnabled()) {
            log.debug("stat64 pathname={}, statbuf={}", path, statbuf);
        }
        return stat64(emulator, path, statbuf);
    }

    protected int stat64(Emulator<DarwinFileIO> emulator, String pathname, Pointer statbuf) {
        FileResult<DarwinFileIO> result = lookup(emulator, pathname);
        if (result.isSuccess()) {
            if (verbose) {
                System.out.printf("File stat '%s' from %s: %s%n", pathname, emulator.getContext().getLRPointer(), result.io.getClass().getName());
            }
            return result.io.fstat(emulator, new Stat64(statbuf));
        }

        if (verbose) {
            System.out.printf("File stat '%s' errno is %d from %s%n", pathname, result.errno, emulator.getContext().getLRPointer());
        }
        return -result.errno;
    }

    private int write_NOCANCEL(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        Pointer buffer = context.getPointerArg(1);
        int count = context.getIntArg(2);
        return write(emulator, fd, buffer, count);
    }

    /**
     * lstat() is identical to stat(), except that if pathname is a symbolic link, then it returns information about the link itself, not the file that it refers to.
     */
    private int lstat(Emulator<DarwinFileIO> emulator, int offset) {
        RegisterContext context = emulator.getContext();
        Pointer pathname = context.getPointerArg(offset);
        Pointer stat = context.getPointerArg(offset + 1);
        String pathStr = pathname.getString(0);
        String path = FilenameUtils.normalize(pathStr, true);
        DarwinFileSystem fileSystem = (DarwinFileSystem) emulator.getFileSystem();
        String target = fileSystem.readLink(path);
        int ret = 0;
        if (target == null) {
            ret = stat64(emulator, path, stat);
        } else {
            fileSystem.statLink(path, target, new Stat64(stat));
        }
        if (log.isDebugEnabled()) {
            log.debug("lstat path={}, pathStr={}, stat={}, ret={}, LR={}", path, pathStr, stat, ret, context.getLRPointer());
        }
        return ret;
    }

    private int fstat(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        Pointer stat = context.getPointerArg(1);
        return fstat(emulator, fd, stat);
    }

    protected int fstat(Emulator<DarwinFileIO> emulator, int fd, Pointer stat) {
        if (log.isDebugEnabled()) {
            log.debug("fstat fd={}, stat={}", fd, stat);
        }

        DarwinFileIO file = fdMap.get(fd);
        if (file == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        if (log.isDebugEnabled()) {
            log.debug("fstat file={}, stat={}", file, stat);
        }
        if (verbose) {
            System.out.printf("File fstat '%s' from %s%n", file, emulator.getContext().getLRPointer());
        }
        return file.fstat(emulator, new Stat64(stat));
    }

    private static final int RLIMIT_NOFILE = 8;        /* number of open files */
    private static final int RLIMIT_POSIX_FLAG = 0x1000;    /* Set bit for strict POSIX */

    private long rlim_cur = 128;
    private long rlim_max = 256;

    private int getrlimit(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int resource = context.getIntArg(0);
        Pointer rlp = context.getPointerArg(1);
        boolean posix = (resource & RLIMIT_POSIX_FLAG) != 0;
        int type = resource & (RLIMIT_POSIX_FLAG - 1);
        String msg = "getrlimit resource=0x" + Integer.toHexString(resource) + ", rlp=" + rlp + ", posix=" + posix + ", type=" + type;
        if (type == RLIMIT_NOFILE) {
            RLimit rLimit = new RLimit(rlp);
            rLimit.rlim_cur = rlim_cur;
            rLimit.rlim_max = rlim_max;
            rLimit.pack();
            if (log.isDebugEnabled()) {
                msg += (", rLimit=" + rLimit);
                log.debug(msg);
            }
            return 0;
        } else {
            log.info(msg);
        }
        return 1;
    }

    private int setrlimit(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int resource = context.getIntArg(0);
        Pointer rlp = context.getPointerArg(1);
        boolean posix = (resource & RLIMIT_POSIX_FLAG) != 0;
        int type = resource & (RLIMIT_POSIX_FLAG - 1);
        String msg = "setrlimit resource=0x" + Integer.toHexString(resource) + ", rlp=" + rlp + ", posix=" + posix + ", type=" + type;
        if (type == RLIMIT_NOFILE) {
            RLimit rLimit = new RLimit(rlp);
            rLimit.unpack();
            rlim_cur = rLimit.rlim_cur;
            rlim_max = rLimit.rlim_max;
            if (log.isDebugEnabled()) {
                msg += (", rLimit=" + rLimit);
                log.debug(msg);
            }
            return 0;
        } else {
            log.info(msg);
        }
        return 1;
    }

    private int _kernelrpc_mach_port_mod_refs_trap(Emulator<?> emulator) {
        Arm64RegisterContext context = emulator.getContext();
        int task = context.getXInt(0);
        int name = context.getXInt(1);
        int right = context.getXInt(2);
        int delta = context.getXInt(3);
        int result = isTask(task) ? ports.modifyReferences(name, right, delta) : Mach.MACH_SEND_INVALID_DEST;
        if (log.isDebugEnabled()) {
            log.debug("_kernelrpc_mach_port_mod_refs_trap task=0x{}, name=0x{}, right={}, delta={}, result={}", Integer.toHexString(task), Integer.toHexString(name), right, delta, result);
        }
        if (verbose) {
            System.out.printf("mach_port_mod_refs 0x%x with right=0x%x from %s%n", name, right, emulator.getContext().getLRPointer());
        }
        return result;
    }

    private int _kernelrpc_mach_port_insert_right_trap(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int task = context.getIntArg(0);
        int name = context.getIntArg(1);
        int poly = context.getIntArg(2);
        int polyPoly = context.getIntArg(3);
        int result = isTask(task) ? ports.insertRight(name, poly, polyPoly) : Mach.MACH_SEND_INVALID_DEST;
        if (log.isDebugEnabled()) {
            log.debug("_kernelrpc_mach_port_insert_right_trap task=0x{}, name=0x{}, poly=0x{}, polyPoly={}, result={}", Integer.toHexString(task), Integer.toHexString(name), Integer.toHexString(poly), polyPoly, result);
        }
        if (verbose) {
            System.out.printf("mach_port_insert_right 0x%x with poly=0x%x from %s%n", name, poly, emulator.getContext().getLRPointer());
        }
        return result;
    }

    private int _kernelrpc_mach_port_construct_trap(Emulator<?> emulator) {
        Arm64RegisterContext context = emulator.getContext();
        int task = context.getXInt(0);
        MachPortOptions options = new MachPortOptions(context.getXPointer(1));
        options.unpack();
        long ctx = context.getXLong(2);
        Pointer name = context.getXPointer(3);
        if (!isTask(task)) {
            return Mach.MACH_SEND_INVALID_DEST;
        }
        int port = ports.construct(options.flags, options.mpl.mpl_qlimit, ctx);
        if (log.isDebugEnabled()) {
            log.debug("_kernelrpc_mach_port_construct_trap options={}, context=0x{}, name={}, port=0x{}", options, Long.toHexString(ctx), name, Integer.toHexString(port));
        }
        if (verbose) {
            System.out.printf("mach_port_construct 0x%x from %s%n", port, emulator.getContext().getLRPointer());
        }
        return returnName(port, name);
    }

    private long getaudit_addr(Emulator<?> emulator) {
        Arm64RegisterContext context = emulator.getContext();
        Pointer addr = context.getXPointer(0);
        int size = context.getXInt(1);
        if (log.isDebugEnabled()) {
            log.debug("getaudit_addr={}, size={}", addr, size);
        }
        return 0;
    }

    private static final int PROC_INFO_CALL_SETCONTROL = 0x5;
    private static final int PROC_SELFSET_THREADNAME = 2;

    private static final int PROC_INFO_CALL_PIDINFO = 0x2;
    private static final int PROC_PIDPATHINFO = 11;
    private static final int PROC_PIDT_SHORTBSDINFO = 13;

    private int proc_info(Emulator<?> emulator, int index) {
        RegisterContext context = emulator.getContext();
        int callNum = context.getIntArg(index);
        int pid = context.getIntArg(index + 1);
        int flavor = context.getIntArg(index + 2);
        long arg = context.getLongArg(index + 3);
        Pointer buffer = context.getPointerArg(index + 4);
        int bufferSize = context.getIntArg(index + 5);

        String executable = executableBundlePath;
        if (executable == null) {
            executable = emulator.getProcessName();
        }
        String msg = "proc_info callNum=" + callNum + ", pid=" + pid + ", flavor=" + flavor + ", arg=" + arg + ", buffer=" + buffer + ", bufferSize=" + bufferSize;
        if (PROC_INFO_CALL_SETCONTROL == callNum && PROC_SELFSET_THREADNAME == flavor) {
            String threadName = buffer.getString(0);
            if (log.isDebugEnabled()) {
                log.debug("{}, newName={}", msg, threadName);
            }
            return 0;
        } else if (PROC_INFO_CALL_PIDINFO == callNum && PROC_PIDT_SHORTBSDINFO == flavor) {
            ProcBsdShortInfo info = new ProcBsdShortInfo(buffer);
            info.unpack();

            String processName = emulator.getProcessName();
            if (processName == null) {
                processName = "unidbg";
            }
            info.pbsi_pid = pid;
            info.pbsi_status = ProcBsdShortInfo.SRUN;
            info.pbsi_comm = Arrays.copyOf(Arrays.copyOf(processName.getBytes(), DarwinSyscall.MAXCOMLEN - 1), DarwinSyscall.MAXCOMLEN);
            info.pbsi_flags = 0x24090;
            info.pbsi_uid = 0;
            info.pbsi_ruid = 0;
            info.pbsi_svuid = 0;
            info.pbsi_gid = 0;
            info.pbsi_rgid = 0;
            info.pbsi_svgid = 0;
            info.pbsi_pgid = 0;
            info.pbsi_ppid = LAUNCHD_PID;
            info.pack();
            if (log.isDebugEnabled()) {
                log.debug("{}, info={}", msg, info);
            }
            return info.size();
        } else if (PROC_INFO_CALL_PIDINFO == callNum && PROC_PIDPATHINFO == flavor && executable != null) {
            byte[] data = executable.getBytes(StandardCharsets.UTF_8);
            if (bufferSize < data.length + 1) {
                throw new UnsupportedOperationException();
            }
            buffer.write(0, Arrays.copyOf(data, data.length + 1), 0, data.length + 1);
            return 0;
        } else {
            log.info(msg);
            Logger log = LoggerFactory.getLogger(AbstractEmulator.class);
            if (log.isDebugEnabled()) {
                emulator.attach().debug("proc_info unhandled: " + msg);
            }
            return -1;
        }
    }

    private int semwait_signal(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int cond_sem = context.getIntArg(0);
        int mutex_sem = context.getIntArg(1);
        int timeout = context.getIntArg(2);
        int relative = context.getIntArg(3);
        long tv_sec = context.getLongArg(4);
        int tv_nsec = context.getIntArg(5);
        return semwait_signal(emulator, cond_sem, mutex_sem, timeout, relative, tv_sec, tv_nsec);
    }

    private static final int SANDBOX_CHECK = 2;

    private int sandbox_ms(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer policyName = context.getPointerArg(0);
        int call = context.getIntArg(1);
        Pointer args = context.getPointerArg(2);
        if (log.isDebugEnabled()) {
            log.debug("sandbox_ms policyName={}, call={}, args={}", policyName.getString(0), call, args);
        }
        if (call == SANDBOX_CHECK) {
            args.getPointer(0).setLong(0, isSandboxed() ? 1 : 0);
        }
        return 0;
    }

    private int issetugid() {
        log.debug("issetugid");
        return 0;
    }

    private long bsdthread_create(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        UnidbgPointer start_routine = context.getPointerArg(0);
        UnidbgPointer arg = context.getPointerArg(1);
        UnidbgPointer stack = context.getPointerArg(2);
        UnidbgPointer thread = context.getPointerArg(3);
        int flags = context.getIntArg(4);

        return bsdthread_create(emulator, start_routine, arg, stack, thread, flags);
    }

    private int bsdthread_register(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        UnidbgPointer thread_start = context.getPointerArg(0);
        UnidbgPointer start_wqthread = context.getPointerArg(1);
        int pthreadSize = context.getIntArg(2);
        UnidbgPointer data = context.getPointerArg(3);
        int dataSize = context.getIntArg(4);
        long offset = context.getLongArg(5);
        if (log.isDebugEnabled()) {
            log.debug("bsdthread_register thread_start={}, start_wqthread={}, pthreadSize={}, data={}, dataSize={}, offset=0x{}", thread_start, start_wqthread, pthreadSize, data, dataSize, Long.toHexString(offset));
        }
        this.start_wqthread = start_wqthread;
        return bsdthread_register(thread_start, pthreadSize);
    }

    private int munmap(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        long timeInMillis = System.currentTimeMillis();
        long start = context.getLongArg(0);
        int length = context.getIntArg(1);
        emulator.getMemory().munmap(start, length);
        if (log.isDebugEnabled()) {
            log.debug("munmap start=0x{}, length={}, offset={}", Long.toHexString(start), length, System.currentTimeMillis() - timeInMillis);
        }
        return 0;
    }

    private int sysctl(Emulator<?> emulator, int offset) {
        RegisterContext context = emulator.getContext();
        Pointer name = context.getPointerArg(offset);
        int namelen = context.getIntArg(offset + 1);
        Pointer buffer = context.getPointerArg(offset + 2);
        Pointer bufferSize = context.getPointerArg(offset + 3);
        Pointer set0 = context.getPointerArg(offset + 4);
        int set1 = context.getIntArg(offset + 5);

        int top = name.getInt(0);
        switch (top) {
            case CTL_UNSPEC: {
                int action = name.getInt(4);
                if (action == 3) {
                    byte[] bytes = set0.getByteArray(0, set1);
                    String sub = new String(bytes, StandardCharsets.UTF_8);
                    log.debug("sysctl CTL_UNSPEC action={}, namelen={}, buffer={}, bufferSize={}, sub={}, set1={}", action, namelen, buffer, bufferSize, sub, set1);
                    switch (sub) {
                        case "unidbg.debug":
                            return verbose || LoggerFactory.getLogger("com.github.unidbg.ios.debug").isDebugEnabled() ? 1 : 0;
                        case "kern.ostype":
                            buffer.setInt(0, CTL_KERN);
                            buffer.setInt(4, KERN_OSTYPE);
                            bufferSize.setLong(0, 8);
                            return 0;
                        case "kern.osrelease":
                            buffer.setInt(0, CTL_KERN);
                            buffer.setInt(4, KERN_OSRELEASE);
                            bufferSize.setLong(0, 8);
                            return 0;
                        case "kern.version":
                            buffer.setInt(0, CTL_KERN);
                            buffer.setInt(4, KERN_VERSION);
                            bufferSize.setLong(0, 8);
                            return 0;
                        case "kern.osversion":
                            buffer.setInt(0, CTL_KERN);
                            buffer.setInt(4, KERN_OSVERSION);
                            bufferSize.setLong(0, 8);
                            return 0;
                        case "kern.osproductversion":
                            buffer.setInt(0, CTL_KERN);
                            buffer.setInt(4, KERN_OSPRODUCTVERSION);
                            bufferSize.setLong(0, 8);
                            return 0;
                        case "kern.boottime":
                            buffer.setInt(0, CTL_KERN);
                            buffer.setInt(4, KERN_BOOTTIME);
                            bufferSize.setLong(0, 8);
                            return 0;
                        case "hw.machine":
                            buffer.setInt(0, CTL_HW);
                            buffer.setInt(4, HW_MACHINE);
                            bufferSize.setLong(0, 8);
                            return 0;
                        case "hw.model":
                            buffer.setInt(0, CTL_HW);
                            buffer.setInt(4, HW_MODEL);
                            bufferSize.setLong(0, 8);
                            return 0;
                        case "hw.cputype":
                            buffer.setInt(0, CTL_HW);
                            buffer.setInt(4, HW_CPU_TYPE);
                            bufferSize.setLong(0, 8);
                            return 0;
                        case "hw.cpusubtype":
                            buffer.setInt(0, CTL_HW);
                            buffer.setInt(4, HW_CPU_SUBTYPE);
                            bufferSize.setLong(0, 8);
                            return 0;
                        case "hw.cpufamily":
                            buffer.setInt(0, CTL_HW);
                            buffer.setInt(4, HW_CPU_FAMILY);
                            bufferSize.setLong(0, 8);
                            return 0;
                        case "hw.cpusubfamily":
                            buffer.setInt(0, CTL_HW);
                            buffer.setInt(4, HW_CPU_SUB_FAMILY);
                            bufferSize.setLong(0, 8);
                            return 0;
                        case "hw.ncpu":
                            buffer.setInt(0, CTL_HW);
                            buffer.setInt(4, HW_NCPU);
                            bufferSize.setLong(0, 8);
                            return 0;
                        case "hw.memsize":
                            buffer.setInt(0, CTL_HW);
                            buffer.setInt(4, HW_MEMSIZE);
                            bufferSize.setLong(0, 8);
                            return 0;
                        case "hw.physicalcpu_max":
                        case "hw.logicalcpu_max":
                            buffer.setInt(0, CTL_HW);
                            buffer.setInt(4, HW_CPU_MAX);
                            bufferSize.setLong(0, 8);
                            return 0;
                        case "sysctl.proc_native":
                            buffer.setInt(0, CTL_UNSPEC);
                            buffer.setInt(4, SYSCTL_PROC_NATIVE);
                            bufferSize.setLong(0, 8);
                            return 0;
                        case "machdep.virtual_address_size":
                            buffer.setInt(0, CTL_MACHDEP);
                            buffer.setInt(4, VIRTUAL_ADDRESS_SIZE);
                            bufferSize.setLong(0, 8);
                            return 0;
                        case "machdep.cpu.brand_string":
                            buffer.setInt(0, CTL_MACHDEP);
                            buffer.setInt(4, CPU_BRAND_STRING);
                            bufferSize.setLong(0, CPU_BRAND.length());
                            return 0;
                        default: {
                            if (sub.startsWith(HW_OPTIONAL_PREFIX)) {
                                String optName = sub.substring(HW_OPTIONAL_PREFIX.length());
                                Integer value = emulator.getBackend().getCpuFeatures().get(optName);
                                if(value != null) {
                                    buffer.setInt(0, CTL_HW);
                                    buffer.setInt(4, HW_OPTIONAL);
                                    buffer.setInt(8, value);
                                    bufferSize.setLong(0, 12);
                                    return 0;
                                } else {
                                    return -1;
                                }
                            }
                            break;
                        }
                    }
                    if (log.isDebugEnabled()) {
                        createBreaker(emulator).debug("sysctl CTL_UNSPEC action=" + action);
                    }
                    log.info("sysctl CTL_UNSPEC action={}, namelen={}, buffer={}, bufferSize={}, sub={}", action, namelen, buffer, bufferSize, sub);
                    return -1;
                } else if (action == SYSCTL_PROC_NATIVE) {
                    bufferSize.setLong(0, 4);
                    buffer.setInt(0, 1);
                    return 0;
                }
                log.info("sysctl CTL_UNSPEC action={}, namelen={}, buffer={}, bufferSize={}, set0={}, set1={}", action, namelen, buffer, bufferSize, set0, set1);
                break;
            }
            case CTL_KERN: {
                int action = name.getInt(4);
                String msg = "sysctl CTL_KERN action=" + action + ", namelen=" + namelen + ", buffer=" + buffer + ", bufferSize=" + bufferSize + ", set0=" + set0 + ", set1=" + set1;
                switch (action) {
                    case KERN_USRSTACK32:
                    case KERN_PROCARGS2:
                        log.info("{}", msg);
                        return 1;
                    case KERN_OSTYPE:
                        log.debug("{}", msg);
                        String osType = getKernelOsType();
                        if (bufferSize != null) {
                            bufferSize.setLong(0, osType.length() + 1);
                        }
                        if (buffer != null) {
                            buffer.setString(0, osType);
                        }
                        return 0;
                    case KERN_OSRELEASE:
                        log.debug("{}", msg);
                        String osRelease = getKernelOsRelease();
                        if (bufferSize != null) {
                            bufferSize.setLong(0, osRelease.length() + 1);
                        }
                        if (buffer != null) {
                            buffer.setString(0, osRelease);
                        }
                        return 0;
                    case KERN_VERSION:
                        log.debug("{}", msg);
                        String version = getKernelVersion();
                        if (bufferSize != null) {
                            bufferSize.setLong(0, version.length() + 1);
                        }
                        if (buffer != null) {
                            buffer.setString(0, version);
                        }
                        return 0;
                    case KERN_ARGMAX:
                        bufferSize.setLong(0, 4);
                        buffer.setInt(0, 128);
                        return 0;
                    case KERN_PROC:
                        int subType = name.getInt(8);
                        if (subType == KERN_PROC_PID) {
                            if (bufferSize != null) {
                                bufferSize.setLong(0, UnidbgStructure.calculateSize(KInfoProc64.class));
                            }
                            KInfoProc64 kInfoProc = null;
                            if (buffer != null) {
                                kInfoProc = new KInfoProc64(buffer);
                                kInfoProc.unpack();

                                kInfoProc.kp_proc.p_flag = 0; // P_TRACED
                                kInfoProc.kp_eproc.e_ucred.cr_uid = 0;
                                kInfoProc.pack();
                            }
                            int pid = name.getInt(0xc);
                            log.debug("{}, subType={}, pid={}, kInfoProc={}", msg, subType, pid, kInfoProc);
                            return 0;
                        }
                        log.info("{}, subType={}", msg, subType);
                        break;
                    case KERN_OSVERSION:
                        log.debug("{}", msg);
                        String osVersion = getBuildVersion();
                        if (bufferSize != null) {
                            bufferSize.setLong(0, osVersion.length() + 1);
                        }
                        if (buffer != null) {
                            buffer.setString(0, osVersion);
                        }
                        return 0;
                    case KERN_OSPRODUCTVERSION:
                        log.debug("{}", msg);
                        String productVersion = ((MachOLoader) emulator.getMemory()).getSystemVersion();
                        if (bufferSize != null) {
                            bufferSize.setLong(0, productVersion.length() + 1);
                        }
                        if (buffer != null) {
                            buffer.setString(0, productVersion);
                        }
                        return 0;
                    case KERN_HOSTNAME:
                        log.debug("{}", msg);
                        String hostName = getKernelHostName();
                        if (bufferSize != null) {
                            bufferSize.setLong(0, hostName.length() + 1);
                        }
                        if (buffer != null) {
                            buffer.setString(0, hostName);
                        }
                        return 0;
                    case KERN_USRSTACK64:
                        if (bufferSize != null) {
                            bufferSize.setLong(0, 8);
                        }
                        if (buffer != null) {
                            buffer.setLong(0, emulator.getMemory().getStackBase());
                        }
                        return 0;
                    case KERN_BOOTTIME:
                        if (bufferSize != null) {
                            bufferSize.setLong(0, UnidbgStructure.calculateSize(TimeVal64.class));
                        }
                        if (buffer != null) {
                            fillKernelBootTime(buffer);
                        }
                        return 0;
                    case KERN_MAXFILESPERPROC:
                        if (bufferSize != null) {
                            bufferSize.setLong(0, 4);
                        }
                        if (buffer != null) {
                            buffer.setInt(0, 256);
                        }
                        return 0;
                    default:
                        log.info("{}", msg);
                        if (log.isDebugEnabled()) {
                            createBreaker(emulator).debug("sysctl unhandled");
                        }
                        break;
                }
                break;
            }
            case CTL_HW: {
                int action = name.getInt(4);
                String msg = "sysctl CTL_HW action=" + action + ", namelen=" + namelen + ", buffer=" + buffer + ", bufferSize=" + bufferSize + ", set0=" + set0 + ", set1=" + set1;
                switch (action) {
                    case HW_MACHINE:
                        log.debug("{}", msg);
                        String machine = getHwMachine();
                        if (bufferSize != null) {
                            bufferSize.setLong(0, machine.length() + 1);
                        }
                        if (buffer != null) {
                            buffer.setString(0, machine);
                        }
                        return 0;
                    case HW_MODEL:
                        log.debug("{}", msg);
                        String model = "N53AP";
                        if (bufferSize != null) {
                            bufferSize.setLong(0, model.length() + 1);
                        }
                        if (buffer != null) {
                            buffer.setString(0, model);
                        }
                        return 0;
                    case HW_NCPU:
                        log.debug("{}", msg);
                        if (bufferSize != null) {
                            bufferSize.setLong(0, 4);
                        }
                        if (buffer != null) {
                            buffer.setInt(0, getHwNcpu()); // 2 cpus
                        }
                        return 0;
                    case HW_PAGESIZE:
                        log.debug("{}", msg);
                        if (bufferSize != null) {
                            bufferSize.setLong(0, 4);
                        }
                        if (buffer != null) {
                            buffer.setInt(0, emulator.getPageSize());
                        }
                        return 0;
                    case HW_CPU_TYPE:
                        log.debug("{}", msg);
                        if (bufferSize != null) {
                            bufferSize.setLong(0, 4);
                        }
                        if (buffer != null) {
                            buffer.setInt(0, CPU_TYPE_ARM);
                        }
                        return 0;
                    case HW_CPU_SUBTYPE:
                        log.debug("{}", msg);
                        if (bufferSize != null) {
                            bufferSize.setLong(0, 4);
                        }
                        if (buffer != null) {
                            buffer.setInt(0, CPU_SUBTYPE_ARM_V7);
                        }
                        return 0;
                    case HW_CPU_SUB_FAMILY:
                        log.debug("{}", msg);
                        if (bufferSize != null) {
                            bufferSize.setLong(0, 4);
                        }
                        if (buffer != null) {
                            buffer.setInt(0, CPUSUBFAMILY_ARM_HC_HD);
                        }
                        return 0;
                    case HW_CPU_FAMILY:
                        log.debug("{}", msg);
                        if (bufferSize != null) {
                            bufferSize.setLong(0, 4);
                        }
                        if (buffer != null) {
                            buffer.setInt(0, 0x37a09642);
                        }
                        return 0;
                    case HW_MEMSIZE:
                        if (bufferSize != null) {
                            bufferSize.setLong(0, 8);
                        }
                        if (buffer != null) {
                            long memSize = 2L * 1024 * 1024 * 1024; // 2G
                            buffer.setLong(0, memSize);
                        }
                        return 0;
                    case HW_CPU_FREQ:
                        if (bufferSize != null) {
                            bufferSize.setLong(0, 4);
                        }
                        if (buffer != null) {
                            buffer.setInt(0, 1800000000);
                        }
                        return 0;
                    case HW_CPU_MAX:
                    case HW_AVAILCPU:
                        if (bufferSize != null) {
                            bufferSize.setLong(0, 4);
                        }
                        if (buffer != null) {
                            buffer.setInt(0, getHwNcpu());
                        }
                        return 0;
                    case HW_OPTIONAL: {
                        int value = name.getInt(8);
                        if (bufferSize != null) {
                            bufferSize.setLong(0, 4);
                        }
                        if (buffer != null) {
                            buffer.setInt(0, value);
                        }
                        return 0;
                    }
                    case HW_CACHELINE:
                    case HW_L1ICACHESIZE:
                    case HW_L1DCACHESIZE:
                    case HW_L2CACHESIZE:
                    case HW_L3CACHESIZE:
                        break;
                }
                log.info("{}", msg);
                break;
            }
            case CTL_MACHDEP: {
                int action = name.getInt(4);
                String msg = "sysctl CTL_MACHDEP action=" + action + ", namelen=" + namelen + ", buffer=" + buffer + ", bufferSize=" + bufferSize + ", set0=" + set0 + ", set1=" + set1;
                if (action == VIRTUAL_ADDRESS_SIZE) {
                    log.debug("{}", msg);
                    bufferSize.setLong(0, 4);
                    buffer.setInt(0, 47);
                    return 0;
                } else if (action == CPU_BRAND_STRING) {
                    log.debug("{}", msg);
                    if (bufferSize != null) {
                        bufferSize.setLong(0, CPU_BRAND.length() + 1);
                    }
                    if (buffer != null) {
                        buffer.setString(0, CPU_BRAND);
                    }
                    return 0;
                }
                log.info("{}", msg);
                break;
            }
            case CTL_NET: {
                int action = name.getInt(4); // AF_ROUTE
                String msg = "sysctl CTL_NET action=" + action + ", namelen=" + namelen + ", buffer=" + buffer + ", bufferSize=" + bufferSize + ", set0=" + set0 + ", set1=" + set1;
                int family = name.getInt(0xc); // AF_INET
                int rt = name.getInt(0x10);
                if (action == AF_ROUTE && rt == NET_RT_IFLIST) {
                    log.debug("{}", msg);
                    try {
                        byte[] list = DarwinUtils.getInterfaceList(isVerbose());
                        if (buffer != null) {
                            buffer.write(0, list, 0, list.length);
                        }
                        if (bufferSize != null) {
                            bufferSize.setLong(0, list.length);
                        }
                        return 0;
                    } catch (IOException e) {
                        throw new IllegalStateException(e);
                    }
                }
                log.info("{}, family={}, rt={}", msg, family, rt);
                if (log.isDebugEnabled()) {
                    createBreaker(emulator).debug("sysctl NET family=" + family);
                }
            }
            default:
                log.info("sysctl top={}, namelen={}, buffer={}, bufferSize={}, set0={}, set1={}", name.getInt(0), namelen, buffer, bufferSize, set0, set1);
                break;
        }
        return 1;
    }

    @Override
    protected void fillKernelBootTime(Pointer buffer) {
        long currentTimeMillis = bootTime;
        long tv_sec = currentTimeMillis / 1000;
        long tv_usec = (currentTimeMillis % 1000) * 1000 + (bootTime / 7 % 1000);
        TimeVal64 timeVal = new TimeVal64(buffer);
        timeVal.tv_sec = tv_sec;
        timeVal.tv_usec = tv_usec;
        timeVal.pack();
    }

    private long open_dprotected_np(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer path = context.getPointerArg(0);
        int flags = context.getIntArg(1);
        int _class = context.getIntArg(2);
        int dpflags = context.getIntArg(3);
        int mode = context.getIntArg(4);
        String pathname = path.getString(0);
        int fd = open(emulator, pathname, flags, mode);
        if (log.isDebugEnabled()) {
            log.debug("open_dprotected_np path={}, flags=0x{}, class={}, dpflags=0x{}, mode=0x{}", pathname, Integer.toHexString(flags), _class, Integer.toHexString(dpflags), Integer.toHexString(mode));
        }
        return fd;
    }

    private long getattrlist(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer path = context.getPointerArg(0);
        Pointer attrListPointer = context.getPointerArg(1);
        UnidbgPointer attrBuf = context.getPointerArg(2);
        int attrBufSize = context.getIntArg(3);
        int options = context.getIntArg(4);
        String pathname = path.getString(0);
        AttrList attrList = new AttrList(attrListPointer);
        attrBuf.setSize(attrBufSize);

        String msg = "getattrlist path=" + pathname + ", attrList=" + attrList + ", attrBuf=" + attrBuf + ", attrBufSize=" + attrBufSize + ", options=0x" + Integer.toHexString(options);
        FileResult<DarwinFileIO> result = resolve(emulator, pathname, IOConstants.O_RDONLY);
        if (result != null && result.isSuccess()) {
            int ret = result.io.getattrlist(emulator, attrList, attrBuf, attrBufSize);
            if (ret != 0) {
                log.info("{}, ret={}", msg, ret);
                if (log.isDebugEnabled() || LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
                    createBreaker(emulator).debug("getattrlist failed");
                }
            } else {
                if (log.isDebugEnabled()) {
                    log.debug("{}, ret={}", msg, ret);
                }
            }
            return ret;
        }

        emulator.getMemory().setErrno(result != null ? result.errno : UnixEmulator.EEXIST);
        return -1;
    }

    private int fsetattrlist(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        AttrList attrList = new AttrList(context.getPointerArg(1));
        UnidbgPointer attrBuf = context.getPointerArg(2);
        int attrBufSize = context.getIntArg(3);
        if (log.isDebugEnabled()) {
            log.debug("fsetattrlist fd={}, attrList={}, attrBuf={}, attrBufSize={}, options=0x{}", fd, attrList, attrBuf, attrBufSize, Integer.toHexString(context.getIntArg(4)));
        }
        DarwinFileIO file = fdMap.get(fd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        attrBuf.setSize(attrBufSize);
        return file.setattrlist(emulator, attrList, attrBuf, attrBufSize);
    }

    private long setattrlist(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer path = context.getPointerArg(0);
        Pointer attrListPointer = context.getPointerArg(1);
        UnidbgPointer attrBuf = context.getPointerArg(2);
        int attrBufSize = context.getIntArg(3);
        int options = context.getIntArg(4);
        String pathname = path.getString(0);
        AttrList attrList = new AttrList(attrListPointer);
        attrBuf.setSize(attrBufSize);

        String msg = "setattrlist path=" + pathname + ", attrList=" + attrList + ", attrBuf=" + attrBuf + ", attrBufSize=" + attrBufSize + ", options=0x" + Integer.toHexString(options);
        FileResult<DarwinFileIO> result = resolve(emulator, pathname, IOConstants.O_RDONLY);
        if (result != null && result.isSuccess()) {
            int ret = result.io.setattrlist(emulator, attrList, attrBuf, attrBufSize);
            if (ret != 0) {
                log.info("{}, ret={}, result={}", msg, ret, result);
            } else {
                if (log.isDebugEnabled()) {
                    log.debug("{}, ret={}, result={}", msg, ret, result);
                }
            }
            return ret;
        }

        emulator.getMemory().setErrno(result != null ? result.errno : UnixEmulator.EACCES);
        log.info(msg);
        return -1;
    }

    private int _kernelrpc_mach_vm_deallocate_trap(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int target = context.getIntArg(0);
        long address = context.getLongArg(1);
        long size = context.getLongArg(2);

        if (log.isDebugEnabled()) {
            log.debug("_kernelrpc_mach_vm_deallocate_trap target={}, address=0x{}, size=0x{}", target, Long.toHexString(address), Long.toHexString(size));
        } else {
            Logger log = LoggerFactory.getLogger("com.github.unidbg.ios.malloc");
            if (log.isDebugEnabled()) {
                log.debug("_kernelrpc_mach_vm_deallocate_trap target={}, address=0x{}, size=0x{}, lr={}", target, Long.toHexString(address), Long.toHexString(size), context.getLRPointer());
            }
        }
        if (size > 0) {
            emulator.getMemory().munmap(address, size);
        }
        return 0;
    }

    private int _kernelrpc_mach_vm_protect_trap(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int target = context.getIntArg(0);
        long address = context.getLongArg(1);
        long size = context.getLongArg(2);
        int set_maximum = context.getIntArg(3);
        int new_protection = context.getIntArg(4);
        long alignedLength = ARM.alignSize(size, emulator.getPageSize());
        if (log.isDebugEnabled()) {
            log.debug("_kernelrpc_mach_vm_protect_trap target={}, address=0x{}, size=0x{}, set_maximum={}, new_protection=0x{}", target, Long.toHexString(address), Long.toHexString(size), set_maximum, Integer.toHexString(new_protection));
        }
        if (address % emulator.getPageSize() != 0) {
            throw new UnsupportedOperationException("address=0x" + Long.toHexString(address) + ", size=0x" + Long.toHexString(size));
        }
        return emulator.getMemory().mprotect(address, (int) alignedLength, new_protection);
    }

    private static boolean isTooLarge(long size) {
        if (Long.compareUnsigned(size, Integer.MAX_VALUE) <= 0) {
            return false;
        }
        log.info("There is no memory of the size 0x{}", Long.toHexString(size));
        return true;
    }

    private int _kernelrpc_mach_vm_map_trap(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int target = context.getIntArg(0);
        Pointer address = context.getPointerArg(1);
        long size = context.getLongArg(2);
        long mask = context.getLongArg(3);
        int flags = context.getIntArg(4);
        int cur_protection = context.getIntArg(5);
        int tag = flags >> 24;
        boolean anywhere = (flags & MachO.VM_FLAGS_ANYWHERE) != 0;
        if (!anywhere) {
            throw new BackendException("_kernelrpc_mach_vm_map_trap fixed");
        }
        if (isTooLarge(size)) {
            return Mach.KERN_NO_SPACE;
        }

        MachOLoader loader = (MachOLoader) emulator.getMemory();
        Pointer value = address.getPointer(0);
        UnidbgPointer pointer;
        if (mask != 0) {
            pointer = UnidbgPointer.pointer(emulator, loader.allocate(size, mask));
        } else {
            pointer = loader.mmap((int) size, cur_protection);
        }
        String msg = "_kernelrpc_mach_vm_map_trap target=" + target + ", address=" + address + ", value=" + value + ", size=0x" + Long.toHexString(size) + ", mask=0x" + Long.toHexString(mask) + ", flags=0x" + Long.toHexString(flags) + ", cur_protection=" + cur_protection + ", pointer=" + pointer + ", anywhere=true, tag=0x" + Integer.toHexString(tag);
        if (log.isDebugEnabled()) {
            log.debug(msg);
        } else {
            Logger log = LoggerFactory.getLogger("com.github.unidbg.ios.malloc");
            if (log.isDebugEnabled()) {
                log.debug(msg);
            }
        }
        address.setPointer(0, pointer);
        return 0;
    }

    private int _kernelrpc_mach_vm_allocate_trap(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int target = context.getIntArg(0);
        Pointer address = context.getPointerArg(1);
        long size = context.getLongArg(2);
        int flags = context.getIntArg(3);
        int tag = flags >> 24;
        boolean anywhere = (flags & MachO.VM_FLAGS_ANYWHERE) != 0;
        if (anywhere) {
            if (isTooLarge(size)) {
                return Mach.KERN_NO_SPACE;
            }
            Pointer value = address.getPointer(0);
            UnidbgPointer pointer = emulator.getMemory().mmap((int) size, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
            pointer.write(0, new byte[(int) size], 0, (int) size);
            address.setPointer(0, pointer);
            String msg = "_kernelrpc_mach_vm_allocate_trap target=" + target + ", address=" + address + ", value=" + value + ", size=0x" + Long.toHexString(size) + ", flags=0x" + Integer.toHexString(flags) + ", pointer=" + pointer + ", anywhere=true, tag=0x" + Integer.toHexString(tag);
            if (log.isDebugEnabled()) {
                log.debug(msg);
            } else {
                Logger log = LoggerFactory.getLogger("com.github.unidbg.ios.malloc");
                if (log.isDebugEnabled()) {
                    log.debug(msg);
                }
            }
        } else {
            long start = address.getLong(0);
            Backend backend = emulator.getBackend();
            if (backend.isHypervisor() && Long.compareUnsigned(start, 1L << 36) >= 0) {
                log.info("_kernelrpc_mach_vm_allocate_trap fixed: start=0x{} exceeds hypervisor IPA address space (36-bit), size=0x{}, flags=0x{}", Long.toHexString(start), Long.toHexString(size), Integer.toHexString(flags));
                return -1;
            }
            return allocateAt(emulator, address, start, size, flags);
        }
        return 0;
    }

    private int _kernelrpc_mach_port_deallocate_trap(Emulator<?> emulator) {
        Backend backend = emulator.getBackend();
        int task = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).intValue();
        int name = backend.reg_read(Arm64Const.UC_ARM64_REG_X1).intValue();
        int result = isTask(task) ? ports.deallocate(name) : Mach.MACH_SEND_INVALID_DEST;
        if (log.isDebugEnabled()) {
            log.debug("_kernelrpc_mach_port_deallocate_trap task=0x{}, name=0x{}, result={}", Integer.toHexString(task), Integer.toHexString(name), result);
        }
        if (verbose) {
            System.out.printf("mach_port_deallocate 0x%x from %s%n", name, emulator.getContext().getLRPointer());
        }
        return result;
    }

    private int _workq_open(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        if (log.isDebugEnabled()) {
            log.debug("_workq_open LR={}", context.getLRPointer());
        }
        if (LoggerFactory.getLogger(AbstractEmulator.class).isTraceEnabled()) {
            createBreaker(emulator).debug("_workq_open");
        }
        return 0;
    }

    private static final int WQOPS_THREAD_RETURN = 4; /* parks the thread back into the kernel */
    private static final int WQOPS_QUEUE_NEWSPISUPP = 0x10; /* this is to check for newer SPI support */
    private static final int WQOPS_QUEUE_REQTHREADS = 0x20; /* request number of threads of a prio */

    private UnidbgPointer start_wqthread;
    private final Deque<WorkqueueThread> parkedThreads = new ArrayDeque<>();

    private void _workq_kernreturn(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int options = context.getIntArg(0);
        Pointer item = context.getPointerArg(1);
        int arg2 = context.getIntArg(2);
        int arg3 = context.getIntArg(3);
        if (log.isDebugEnabled()) {
            log.debug("_workq_kernreturn options=0x{}, item={}, arg2={}, arg3=0x{}, LR={}", Integer.toHexString(options), item, arg2, Integer.toHexString(arg3), context.getLRPointer());
        }
        if (LoggerFactory.getLogger(AbstractEmulator.class).isTraceEnabled()) {
            createBreaker(emulator).debug("_workq_kernreturn options=0x" + Integer.toHexString(options));
        }
        switch (options) {
            case WQOPS_QUEUE_NEWSPISUPP:
                break;
            case WQOPS_QUEUE_REQTHREADS:
                requestWorkqueueThreads(emulator, arg2, arg3);
                break;
            case WQOPS_THREAD_RETURN: {
                WorkqueueThread thread = emulator.get(Task.TASK_KEY);
                thread.park(emulator);
                parkedThreads.push(thread);
                throw new ThreadContextSwitchException();
            }
            default:
                throw new UnsupportedOperationException("_workq_kernreturn options=0x" + Integer.toHexString(options) + ", item=" + item + ", arg2=" + arg2 + ", arg3=0x" + Integer.toHexString(arg3));
        }
    }

    /**
     * Libdispatch has blocks to run on so many threads more.
     */
    private void requestWorkqueueThreads(Emulator<?> emulator, int count, int request) {
        if (!threadDispatcherEnabled) {
            log.info("No thread runs the blocks of a global queue without the thread dispatcher: count={}, request=0x{}, LR={}", count, Integer.toHexString(request), emulator.getContext().getLRPointer());
            return;
        }
        for (int i = 0; i < count; i++) {
            WorkqueueThread parked = parkedThreads.poll();
            if (parked != null) {
                parked.reuse(request);
            } else {
                int threadId = incrementThreadId(emulator);
                WorkqueueThread worker = new WorkqueueThread(emulator, threadId, getThreadPort(threadId), start_wqthread, pthreadSize, request);
                emulator.getThreadDispatcher().addThread(worker);
                worker.setSigMaskSet(new UnixSigSet(Signals.WORKER_MASK)); // not that of the thread that needs it
            }
        }
    }

    // https://github.com/lunixbochs/usercorn/blob/master/go/kernel/mach/ports.go
    private int mach_msg_trap(Emulator<?> emulator) {
        return mach_msg(emulator, emulator.getContext().getPointerArg(0));
    }

    private int mach_msg_overwrite_trap(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer rcv_msg = context.getPointerArg(7);
        return mach_msg(emulator, rcv_msg == null ? context.getPointerArg(0) : rcv_msg);
    }

    /**
     * @param rcv_msg where the message that is received goes
     */
    private int mach_msg(Emulator<?> emulator, Pointer rcv_msg) {
        RegisterContext context = emulator.getContext();
        Pointer msg = context.getPointerArg(0);
        int option = context.getIntArg(1);
        int send_size = context.getIntArg(2);
        int rcv_size = context.getIntArg(3);
        int rcv_name = context.getIntArg(4);
        int timeout = context.getIntArg(5);
        if (log.isDebugEnabled()) {
            log.debug("mach_msg msg={}, option=0x{}, send_size={}, rcv_size={}, rcv_name=0x{}, timeout={}, rcv_msg={}, LR={}", msg, Integer.toHexString(option), send_size, rcv_size, Integer.toHexString(rcv_name), timeout, rcv_msg, context.getLRPointer());
        }
        MessageCall call = getMessenger(emulator).start(msg, option, send_size, rcv_size, rcv_name, timeout, rcv_msg);
        if (call.isReady()) {
            int result = call.finish();
            if (result == Mach.MACH_SEND_TIMED_OUT || result == Mach.MACH_RCV_TIMED_OUT) {
                yieldThread(emulator, result); // it may try again and again until another thread has done its part
            }
            return result;
        }
        if (canWait(emulator)) {
            return waitFor(emulator, new PollWaiter(call::isReady, call::finish, -1, call::interrupt));
        }
        waitInJava("mach_msg", call::isReady, call.getTimeout());
        return call.finish();
    }

    @Override
    final int handleMessage(Emulator<?> emulator, UnidbgPointer message, MachMessage machMessage) {
        Backend backend = emulator.getBackend();
        final MachMsgHeader header = new MachMsgHeader(message);
        header.unpack();
        log.debug("handleMessage header={}", header);

        final UnidbgPointer request = (UnidbgPointer) message.share(header.size());

        switch (header.msgh_id) {
            case 3409: // task_get_special_port
            {
                TaskGetSpecialPortRequest args = new TaskGetSpecialPortRequest(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("task_get_special_port request={}", args);
                }

                if (args.which == TASK_BOOTSTRAP_PORT) {
                    TaskGetSpecialPortReply reply = new TaskGetSpecialPortReply(request);
                    reply.unpack();

                    header.toReply(true, reply.size());

                    reply.body.msgh_descriptor_count = 1;
                    reply.port.setSendRight(getServicePort("bootstrap"));
                    reply.pack();
                    if (log.isDebugEnabled()) {
                        log.debug("task_get_special_port reply={}", reply);
                    }
                    if (verbose) {
                        System.out.printf("task_get_special_port 0x%x from %s%n", reply.port.name, emulator.getContext().getLRPointer());
                    }

                    return MACH_MSG_SUCCESS;
                }
                break;
            }
            case 200: // host_info
            {
                HostInfoRequest args = new HostInfoRequest(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("host_info args={}", args);
                }

                if (args.flavor == HOST_PRIORITY_INFO) {
                    HostInfoReply reply = new HostInfoReply(request);
                    reply.unpack();

                    header.toReply(false, reply.size());

                    reply.NDR = args.NDR;
                    reply.retCode = 0; // success
                    reply.host_info_outCnt = 8;
                    reply.host_info_out.kernel_priority = 0;
                    reply.host_info_out.system_priority = 0;
                    reply.host_info_out.server_priority = 0;
                    reply.host_info_out.user_priority = 0;
                    reply.host_info_out.depress_priority = 0;
                    reply.host_info_out.idle_priority = 0;
                    reply.host_info_out.minimum_priority = 10;
                    reply.host_info_out.maximum_priority = -10;
                    reply.pack();

                    if (log.isDebugEnabled()) {
                        log.debug("host_info reply={}", reply);
                    }
                    return MACH_MSG_SUCCESS;
                }
                break;
            }
            case 206: // host_get_clock_service
            {
                HostGetClockServiceRequest args = new HostGetClockServiceRequest(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("host_get_clock_service args={}", args);
                }

                HostGetClockServiceReply reply = new HostGetClockServiceReply(request);
                reply.unpack();

                header.toReply(true, reply.size());

                reply.body.msgh_descriptor_count = 1;
                reply.clock_server.setSendRight(getServicePort(getClockName(args.clock_id)));
                reply.pack();
                if (log.isDebugEnabled()) {
                    log.debug("host_get_clock_service reply={}", reply);
                }
                return MACH_MSG_SUCCESS;
            }
            case 3418: // semaphore_create
            {
                SemaphoreCreateRequest args = new SemaphoreCreateRequest(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("semaphore_create args={}", args);
                }

                SemaphoreCreateReply reply = new SemaphoreCreateReply(request);
                reply.unpack();

                header.toReply(true, reply.size());

                reply.body.msgh_descriptor_count = 1;
                reply.semaphore.setSendRight(createSemaphore(args.value));
                reply.pack();
                if (log.isDebugEnabled()) {
                    log.debug("semaphore_create reply={}", reply);
                }
                return MACH_MSG_SUCCESS;
            }
            case 3419: // semaphore_destroy
            {
                SemaphoreDestroyRequest args = new SemaphoreDestroyRequest(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("semaphore_destroy args={}", args);
                }
                MachPort semaphore = machMessage.getPort(0);
                if (!(semaphore instanceof SemaphorePort)) {
                    return replyResult(request, header, Mach.KERN_INVALID_ARGUMENT);
                }
                semaphore.destroy();
                return replyResult(request, header, Mach.KERN_SUCCESS);
            }
            case 4807: // vm_copy
            {
                VmCopy64Request args = new VmCopy64Request(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("vm_copy args={}, lr={}", args, UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_LR));
                }

                byte[] data = backend.mem_read(args.source_address, args.size);
                emulator.getMemory().pointer(args.dest_address).write(data);

                VmCopyReply reply = new VmCopyReply(request);
                reply.unpack();

                header.toReply(false, reply.size());

                reply.retCode = 0;
                reply.NDR = args.NDR;
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("vm_copy reply={}, header={}", reply, header);
                }
                return MACH_MSG_SUCCESS;
            }
            case 4813: // _kernelrpc_mach_vm_remap
            {
                VmRemapRequest args = new VmRemapRequest(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("_kernelrpc_mach_vm_remap args={}, lr={}", args, UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_LR));
                }

                if ((args.anywhere != MachO.VM_FLAGS_OVERWRITE && args.anywhere != MachO.VM_FLAGS_FIXED) ||
                        args.mask != 0) {
                    throw new UnsupportedOperationException("_kernelrpc_mach_vm_remap anywhere=0x" + Integer.toHexString(args.anywhere) + ", mask=0x" + Long.toHexString(args.mask));
                }

                MachOLoader loader = (MachOLoader) emulator.getMemory();
                loader.remap(args);
                if (args.copy != 0) {
                    byte[] data = backend.mem_read(args.getSourceAddress(), args.size);
                    loader.pointer(args.target_address).write(data);
                }

                VmRemapReply reply = new VmRemapReply(request);
                reply.unpack();

                header.toReply(false, reply.size());

                reply.body.msgh_descriptor_count = 1;
                reply.retCode = 0;
                reply.target_address1 = (int) args.target_address;
                reply.target_address2 = (int) (args.target_address >> 32);
                reply.cur_protection = args.inheritance;
                reply.max_protection = args.inheritance;
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("_kernelrpc_mach_vm_remap reply={}, header={}", reply, header);
                }
                return MACH_MSG_SUCCESS;
            }
            case 4815: // vm_region_recurse_64
            {
                VmRegionRecurse64Request args = new VmRegionRecurse64Request(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("vm_region_recurse_64 args={}", args);
                }

                MemoryMap memoryMap = null;
                for (MemoryMap mm : emulator.getMemory().getMemoryMap()) {
                    if (args.getAddress() >= mm.base && args.getAddress() < mm.base + mm.size) {
                        memoryMap = mm;
                        break;
                    }
                }
                if (memoryMap == null) {
                    return replyResult(request, header, Mach.KERN_INVALID_ADDRESS);
                }

                VmRegionRecurse64Reply reply = new VmRegionRecurse64Reply(request);
                reply.unpack();

                header.toReply(false, reply.size());

                reply.NDR = args.NDR;
                reply.retCode = 0; // success
                reply.addressLow = (int) memoryMap.base;
                reply.addressHigh = (int) (memoryMap.base >> 32L);
                reply.sizeLow = (int) memoryMap.size;
                reply.sizeHigh = (int) (memoryMap.size >> 32L);
                reply.infoCnt = 7;
                reply.nestingDepth = args.nestingDepth;
                reply.info.protection = memoryMap.prot;
                reply.info.max_protection = memoryMap.prot;
                reply.info.inheritance = memoryMap.prot;
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("vm_region_recurse_64 reply={}, memoryMap={}", reply, memoryMap);
                }
                return MACH_MSG_SUCCESS;
            }
            case 3413: { // task_set_exception_ports
                TaskSetExceptionPortsRequest args = new TaskSetExceptionPortsRequest(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("task_set_exception_ports args={}, lr={}", args, UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_LR));
                }

                TaskSetExceptionPortsReply reply = new TaskSetExceptionPortsReply(request);
                reply.unpack();

                header.toReply(false, reply.size());

                reply.NDR = args.NDR;
                reply.retCode = 0;
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("task_set_exception_ports reply={}, header={}", reply, header);
                }

                return MACH_MSG_SUCCESS;
            }
            case 3414: // task_get_exception_ports
            {
                TaskGetExceptionPortsRequest args = new TaskGetExceptionPortsRequest(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("task_get_exception_ports args={}, lr={}", args, UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_LR));
                }

                TaskGetExceptionPortsReply reply = new TaskGetExceptionPortsReply(request);
                reply.unpack();

                header.toReply(true, reply.size());

                args.NDR.mig_vers = 0x20;
                reply.NDR = args.NDR;
                reply.retCode = 0;
                reply.header = new int[32];
                reply.reserved = new byte[0x100];
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("task_get_exception_ports reply={}", reply);
                }
                return MACH_MSG_SUCCESS;
            }
            case 3404: // mach_ports_lookup
            {
                MachPortsLookupReply64 reply = new MachPortsLookupReply64(request);
                reply.unpack();

                header.toReply(true, reply.size());

                reply.retCode = 1;
                reply.outPortLow = (int) request.toUIntPeer();
                reply.outPortHigh = (int) (request.peer >> 32L);
                reply.mask = 0x2110000;
                reply.cnt = 0;
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("mach_ports_lookup reply={}", reply);
                }
                if (verbose) {
                    System.out.printf("mach_ports_lookup from %s%n", emulator.getContext().getLRPointer());
                }
                return MACH_MSG_SUCCESS;
            }
            case 404: { // vproc_mig_look_up2
                return vproc_mig_look_up2(request, header);
            }
            case 78945669: { // notify_server_register_plain
                NotifyServerRegisterPlain64Request args = new NotifyServerRegisterPlain64Request(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    Pointer pointer = UnidbgPointer.pointer(emulator, args.nameLow | (long) args.nameHigh << 32L);
                    log.debug("notify_server_register_plain args={}, name={}", args, pointer == null ? null : new String(pointer.getByteArray(0, args.nameCnt), StandardCharsets.UTF_8));
                }

                NotifyServerRegisterPlainReply reply = new NotifyServerRegisterPlainReply(request);
                reply.unpack();

                header.toReply(false, reply.size());

                reply.body.msgh_descriptor_count = 1;
                reply.ret = 0;
                reply.code = 0;
                reply.clientId = NOTIFY_CLIENT_ID;
                reply.status = NOTIFY_STATUS_OK;
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("notify_server_register_plain reply={}", reply);
                }
                return MACH_MSG_SUCCESS;
            }
            case 78945681: { // notify_server_get_state
                NotifyServerGetStateRequest args = new NotifyServerGetStateRequest(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("notify_server_get_state args={}", args);
                }

                NotifyServerGetStateReply reply = new NotifyServerGetStateReply(request);
                reply.unpack();

                header.toReply(false, reply.size());

                reply.body.msgh_descriptor_count = 1;
                reply.ret = 0;
                reply.code = 0;
                reply.version = 0;
                reply.pid = emulator.getPid();
                reply.status = NOTIFY_STATUS_OK;
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("notify_server_get_state reply={}", reply);
                }
                return MACH_MSG_SUCCESS;
            }
            case 78945679: { // notify_server_cancel
                NotifyServerCancelRequest args = new NotifyServerCancelRequest(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("notify_server_cancel args={}", args);
                }

                NotifyServerCancelReply reply = new NotifyServerCancelReply(request);
                reply.unpack();

                header.toReply(false, reply.size());

                reply.body.msgh_descriptor_count = 1;
                reply.ret = 0;
                reply.code = 0;
                reply.status = NOTIFY_STATUS_OK;
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("notify_server_cancel reply={}", reply);
                }
                return MACH_MSG_SUCCESS;
            }
            case 78945670: { // notify_server_register_check
                NotifyServerRegisterCheck64Request args = new NotifyServerRegisterCheck64Request(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    Pointer pointer = UnidbgPointer.pointer(emulator, (args.nameLow & 0xffffffffL) | (long) args.nameHigh << 32L);
                    log.debug("notify_server_register_check args={}, name={}", args, pointer == null ? null : new String(pointer.getByteArray(0, args.namelen), StandardCharsets.UTF_8));
                }

                NotifyServerRegisterCheckReply reply = new NotifyServerRegisterCheckReply(request);
                reply.unpack();

                header.toReply(false, reply.size());

                reply.body.msgh_descriptor_count = 1;
                reply.ret = 0;
                reply.code = 0;
                reply.shmsize = 0;
                reply.slot = 0;
                reply.clientId = NOTIFY_CLIENT_ID;
                reply.status = NOTIFY_STATUS_OK;
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("notify_server_register_check reply={}", reply);
                }
                return MACH_MSG_SUCCESS;
            }
            case 118: { // asl_server_message
                AslServerMessageRequest args = new AslServerMessageRequest(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("asl_server_message args={}", args);
                }
                return MACH_MSG_SUCCESS;
            }
            case 78945673: { // notify_server_register_mach_port
                NotifyServerRegisterMachPort64Request args = new NotifyServerRegisterMachPort64Request(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    Pointer pointer = UnidbgPointer.pointer(emulator, args.nameLow | (long) args.nameHigh << 32L);
                    log.debug("notify_server_register_mach_port args={}, name={}", args, pointer == null ? null : new String(pointer.getByteArray(0, args.namelen), StandardCharsets.UTF_8));
                }

                NotifyServerRegisterMachPortReply reply = new NotifyServerRegisterMachPortReply(request);
                reply.unpack();

                header.toReply(false, reply.size());

                reply.body.msgh_descriptor_count = 1;
                reply.ret = 0;
                reply.code = 0;
                reply.clientId = NOTIFY_CLIENT_ID;
                reply.status = NOTIFY_STATUS_OK;
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("notify_server_register_mach_port reply={}", reply);
                }
                return MACH_MSG_SUCCESS;
            }
            case 205: { // host_get_io_master
                MachPortReply reply = new MachPortReply(request);
                reply.unpack();

                header.toReply(true, reply.size());

                reply.body.msgh_descriptor_count = 1;
                reply.port.setSendRight(getServicePort("IO master"));
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("host_get_io_master reply={}", reply);
                }
                return MACH_MSG_SUCCESS;
            }
            case 2873: { // io_service_get_matching_service
                IOServiceGetMatchingServiceRequest args = new IOServiceGetMatchingServiceRequest(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("io_service_get_matching_service args={}, matching={}", args, args.getMatching());
                }

                MachPortReply reply = new MachPortReply(request);
                reply.unpack();

                header.toReply(true, reply.size());

                reply.body.msgh_descriptor_count = 1;
                reply.port.setSendRight(getServicePort("IO service"));
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("io_service_get_matching_service reply={}", reply);
                }
                return MACH_MSG_SUCCESS;
            }
            case 2868: { // io_service_add_notification
                IOServiceAddNotificationRequest args = new IOServiceAddNotificationRequest(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("io_service_add_notification args={}, matching={}", args, args.getMatching());
                }

                MachPortReply reply = new MachPortReply(request);
                reply.unpack();

                header.toReply(true, reply.size());

                reply.body.msgh_descriptor_count = 1;
                reply.port.setSendRight(getServicePort("IO notification"));
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("io_service_add_notification reply={}", reply);
                }
                return MACH_MSG_SUCCESS;
            }
            case 4816: { // vm_region_64
                VmRegion64Request args = new VmRegion64Request(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("vm_region_64 args={}", args);
                }
                if (args.flavor != VmRegion64Request.VM_REGION_BASIC_INFO_64) {
                    throw new UnsupportedOperationException("flavor=" + args.flavor);
                }

                VmRegion64Reply reply = new VmRegion64Reply(request);
                reply.unpack();

                header.toReply(true, reply.size());

                MemoryMap memoryRegion = null;
                for (MemoryMap memoryMap : emulator.getMemory().getMemoryMap()) {
                    if (memoryMap.base >= args.address) {
                        memoryRegion = memoryMap;
                        break;
                    }
                }

                if (memoryRegion == null) {
                    log.debug("vm_region_64 no region at address=0x{}", Long.toHexString(args.address));
                    return replyResult(request, header, Mach.KERN_INVALID_ADDRESS);
                }

                reply.NDR.mig_vers = 1;
                reply.NDR.int_rep = 0;
                reply.retCode2 = 0x110000;
                reply.outCnt = VmRegion64Request.VM_REGION_BASIC_INFO_COUNT_64;
                reply.address = memoryRegion.base;
                reply.size = memoryRegion.size;
                reply.info.protection = memoryRegion.prot;
                reply.info.max_protection = memoryRegion.prot;
                reply.info.inheritance = 0;
                reply.info.shared = false;
                reply.info.reserved = false;
                reply.info.offset = 0;
                reply.info.behavior = 0;
                reply.info.user_wired_count = 0;
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("vm_region_64 reply={}", reply);
                }

                return MACH_MSG_SUCCESS;
            }
            case 3405: { // task_info
                TaskInfoRequest args = new TaskInfoRequest(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("task_info args={}", args);
                }

                if (args.flavor == TaskInfoRequest.TASK_DYLD_INFO) {
                    TaskDyldInfoReply reply = new TaskDyldInfoReply(request);
                    reply.unpack();

                    header.toReply(false, reply.size());

                    reply.retCode = 0;
                    reply.task_info_outCnt = UnidbgStructure.calculateSize(TaskDyldInfo.class) / 4;
                    reply.dyldInfo.allocateAllImage(emulator);
                    reply.pack();

                    if (log.isDebugEnabled()) {
                        log.debug("task_info TASK_DYLD_INFO reply={}", reply);
                    }
                    return MACH_MSG_SUCCESS;
                }
                if (args.flavor == TaskInfoRequest.TASK_VM_INFO) {
                    TaskVmInfoReply64 reply = new TaskVmInfoReply64(request);
                    reply.unpack();

                    header.toReply(false, reply.size());

                    reply.retCode = 0;
                    reply.task_info_outCnt = UnidbgStructure.calculateSize(TaskVmInfo64.class) / 4;
                    reply.vmInfo.virtual_size = 0x100000000L;
                    reply.vmInfo.region_count = emulator.getMemory().getMemoryMap().size();
                    reply.vmInfo.page_size = emulator.getPageSize();
                    reply.pack();

                    if (log.isDebugEnabled()) {
                        log.debug("task_info TASK_VM_INFO reply={}", reply);
                    }
                    return MACH_MSG_SUCCESS;
                }
                if (args.flavor == TaskInfoRequest.TASK_BASIC_INFO_64_2) {
                    TaskBasicInfoReply64V2 reply = new TaskBasicInfoReply64V2(request);
                    reply.unpack();

                    header.toReply(false, reply.size());

                    reply.retCode = 0;
                    reply.task_info_outCnt = UnidbgStructure.calculateSize(TaskBasicInfoReply64V2.class) / 4;
                    // get usage size;
                    reply.basicInfo.suspendCount = 0;
                    // 1gb
                    reply.basicInfo.virtualSize = 1024 * 1024 * 1024;
                    // 100m
                    reply.basicInfo.residentSize = 100 * 1024 * 1024;
                    //
                    reply.basicInfo.userTime = 0;
                    reply.basicInfo.systemTime = 0;
                    reply.pack();

                    if (log.isDebugEnabled()) {
                        log.debug("task_info TASK_BASIC_INFO_64_2 reply={}", reply);
                    }
                    return MACH_MSG_SUCCESS;
                }
                log.warn("task_info flavor={}", args.flavor);
                if (LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
                    createBreaker(emulator).debug("Unsupported task_info flavor=" + args.flavor);
                }
                return -1;
            }
            case 3402: { // task_threads
                TaskThreadsReply64 reply = new TaskThreadsReply64(request);
                reply.unpack();

                header.toReply(true, reply.size());

                reply.body.msgh_descriptor_count = 1;
                reply.act_list = UnidbgPointer.nativeValue(request);
                reply.mask = 0x2110000;
                reply.act_listCnt = 0;
                reply.pack();

                log.debug("task_threads reply={}", reply);
                return MACH_MSG_SUCCESS;
            }
            case 1000: { // clock_get_time
                boolean isCalendar = ports.getPort(header.msgh_remote_port) == servicePorts.get(getClockName(CALENDAR_CLOCK));
                long nanos = isCalendar ? TimeUnit.MICROSECONDS.toNanos(currentTimeMicros()) : mach_absolute_time();

                ClockGetTimeReply reply = new ClockGetTimeReply(request);
                reply.unpack();

                header.toReply(false, reply.size());

                reply.retCode = 0;
                reply.tv_sec = (int) (nanos / 1000000000);
                reply.tv_nsec = (int) (nanos % 1000000000);
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("clock_get_time isCalendar={}, reply={}", isCalendar, reply);
                }
                return MACH_MSG_SUCCESS;
            }
            case 4808: // vm_read_overwrite
            {
                VmReadOverwriteRequest args = new VmReadOverwriteRequest(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("vm_read_overwrite args={}, lr={}", args, UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_LR));
                }

                byte[] data = backend.mem_read(args.address, args.size);
                emulator.getMemory().pointer(args.data).write(data);

                VmReadOverwriteReply reply = new VmReadOverwriteReply(request);
                reply.unpack();

                header.toReply(false, reply.size());

                reply.retCode = 0;
                reply.NDR = args.NDR;
                reply.outSize = args.size;
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("vm_read_overwrite reply={}, header={}", reply, header);
                }
                return MACH_MSG_SUCCESS;
            }
            case 3603: { // _thread_get_state
                ThreadStateRequest args = new ThreadStateRequest(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("_thread_get_state args={}", request);
                }

                ThreadStateReply64 reply = new ThreadStateReply64(request);
                reply.unpack();
                header.toReply(false, reply.size());

                if (args.flavor != ThreadStateRequest.ARM_THREAD_STATE64) {
                    reply.retCode = 4;
                    reply.pack();
                    if (log.isDebugEnabled()) {
                        log.debug("_thread_get_state unsupported flavor={}, reply={}", args.flavor, reply);
                    }
                    return MACH_MSG_SUCCESS;
                }

                reply.retCode = 0;
                reply.outCnt = ThreadStateRequest.ARM_THREAD_STATE64_COUNT;
                for (int reg = Arm64Const.UC_ARM64_REG_X0; reg <= Arm64Const.UC_ARM64_REG_X28; reg++) {
                    reply.state.__x[reg - Arm64Const.UC_ARM64_REG_X0] = backend.reg_read(reg).longValue();
                }
                reply.state.__fp = backend.reg_read(Arm64Const.UC_ARM64_REG_FP).longValue();
                reply.state.__lr = backend.reg_read(Arm64Const.UC_ARM64_REG_LR).longValue();
                reply.state.__sp = backend.reg_read(Arm64Const.UC_ARM64_REG_SP).longValue();
                reply.state.__pc = backend.reg_read(Arm64Const.UC_ARM64_REG_PC).longValue();
                reply.state.__cpsr = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).intValue();
                reply.state.__pad = 0;
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("_thread_get_state reply={}", reply);
                }
                return MACH_MSG_SUCCESS;
            }
            case 3612: { // _thread_info
                ThreadInfoRequest args = new ThreadInfoRequest(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("_thread_info args={}", args);
                }

                final int THREAD_BASIC_INFO = 3;
                if (args.flavor != THREAD_BASIC_INFO) {
                    throw new UnsupportedOperationException();
                }

                ThreadBasicInfoReply reply = new ThreadBasicInfoReply(request);
                reply.unpack();

                header.toReply(false, reply.size());

                final int THREAD_BASIC_INFO_COUNT = 10;
                final int POLICY_TIMESHARE = 1;
                final int TH_STATE_RUNNING = 1;
                reply.retCode = 0;
                reply.outCnt = THREAD_BASIC_INFO_COUNT;
                reply.info.user_time.tv_sec = 0;
                reply.info.user_time.tv_usec = 177546;
                reply.info.system_time.tv_sec = 0;
                reply.info.system_time.tv_usec = 0;
                reply.info.cpu_usage = 343;
                reply.info.policy = POLICY_TIMESHARE;
                reply.info.run_state = TH_STATE_RUNNING;
                reply.info.flags = 0;
                reply.info.suspend_count = 0;
                reply.info.sleep_time = 0;
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("_thread_info reply={}", reply);
                }
                return MACH_MSG_SUCCESS;
            }
            case 4811: { // _kernelrpc_mach_vm_map
                MachVmMapRequest args = new MachVmMapRequest(request);
                args.unpack();
                log.debug("_kernelrpc_mach_vm_map args={}", args);

                MachVmMapReply reply = new MachVmMapReply(request);
                reply.unpack();

                header.toReply(false, reply.size());

                reply.NDR = args.NDR;
                reply.retCode = 0;
                {
                    MachOLoader loader = (MachOLoader) emulator.getMemory();
                    UnidbgPointer pointer;
                    if (args.mask != 0) {
                        pointer = UnidbgPointer.pointer(emulator, loader.allocate(args.size, args.mask));
                    } else {
                        pointer = loader.mmap((int) args.size, args.cur_protection);
                    }
                    reply.address = UnidbgPointer.nativeValue(pointer);
                }
                reply.pack();
                log.debug("_kernelrpc_mach_vm_map reply={}, header={}", reply, header);
                return MACH_MSG_SUCCESS;
            }
            case 4817: { // mach_make_memory_entry_64
                MakeMemoryEntryRequest args = new MakeMemoryEntryRequest(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("mach_make_memory_entry_64 args={}", args);
                }
                MakeMemoryEntryReply reply = new MakeMemoryEntryReply(request);
                reply.unpack();

                header.toReply(true, reply.size());

                reply.status = 1;
                reply.object_handle = 0;
                reply.retCode = 0;
                reply.flags = 0x110000;
                reply.NDR = args.NDR;
                reply.outSize = args.size;
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("mach_make_memory_entry_64 reply={}, header={}", reply, header);
                }
                return MACH_MSG_SUCCESS;
            }
            case 4818: { // vm_purgable_control
                PurgableControlRequest args = new PurgableControlRequest(request);
                args.unpack();
                log.debug("vm_purgable_control args={}", args);

                PurgableControlReply reply = new PurgableControlReply(request);
                reply.unpack();

                header.toReply(false, reply.size());

                final int VM_PURGABLE_EMPTY = 2;
                reply.NDR = args.NDR;
                reply.retCode = 0;
                reply.state = VM_PURGABLE_EMPTY;
                reply.pack();
                log.debug("vm_purgable_control reply={}, header={}", reply, header);
                return MACH_MSG_SUCCESS;
            }
            case 217: { // host_request_notification of a change of the calendar, which there is none of here
                return replyResult(request, header, Mach.KERN_SUCCESS);
            }
            case 216: // host_statistics
                if (host_statistics(request, header)) {
                    return MACH_MSG_SUCCESS;
                }
                break;
            default:
                break;
        }

        log.warn("mach_msg_trap message={}, body={}, lr={}", machMessage, Hex.encodeHexString(machMessage.getBody()), UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_LR));
        if (log.isDebugEnabled() || LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
            createBreaker(emulator).debug("Unhandled mach_msg_trap id=" + header.msgh_id);
        }
        return -1;
    }

    private static final int NOTIFY_CLIENT_ID = 0x88;

    private int task_self_trap() {
        int name = ports.copyOut(taskPort.makeSend());
        log.debug("task_self_trap name=0x{}", Integer.toHexString(name));
        return name;
    }

    private int host_self_trap() {
        int name = getServicePort("host");
        log.debug("host_self_trap name=0x{}", Integer.toHexString(name));
        return name;
    }

    private int mach_reply_port() {
        int name = ports.createPort();
        log.debug("mach_reply_port name=0x{}", Integer.toHexString(name));
        return name;
    }

    private int audit_session_self() {
        int name = getServicePort("audit session");
        log.debug("audit_session_self name=0x{}", Integer.toHexString(name));
        return name;
    }

    /**
     * @param extended true for kevent64, which has flags before the timeout
     */
    private int kevent(Emulator<?> emulator, boolean extended) {
        RegisterContext context = emulator.getContext();
        int kq = context.getIntArg(0);
        Pointer changelist = context.getPointerArg(1);
        int nchanges = context.getIntArg(2);
        Pointer eventlist = context.getPointerArg(3);
        int nevents = context.getIntArg(4);
        if (extended && context.getIntArg(5) != 0) { // iOS 7 has none
            throw new UnsupportedOperationException("kevent64 flags=0x" + Integer.toHexString(context.getIntArg(5)));
        }
        Pointer timeout = context.getPointerArg(extended ? 6 : 5);
        return kevent(emulator, kq, changelist, nchanges, eventlist, nevents, extended, TimeSpec.createTimeSpec(emulator, timeout));
    }

    private int sigprocmask(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int how = context.getIntArg(0);
        Pointer set = context.getPointerArg(1);
        Pointer oldset = context.getPointerArg(2);
        return sigprocmask(emulator, how, set, oldset);
    }

    private int sigaltstack(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer nstack = context.getPointerArg(0);
        Pointer ostack = context.getPointerArg(1);
        if (log.isDebugEnabled()) {
            log.debug("sigaltstack nstack={}, ostack={}", nstack, ostack);
        }
        return 0;
    }

    protected long gettimeofday(Emulator<?> emulator) {
        EditableArm64RegisterContext context = emulator.getContext();
        long micros = currentTimeMicros();
        long tv_sec = micros / 1000000;
        long tv_usec = micros % 1000000;
        context.setXLong(1, tv_usec);

        Pointer tv = context.getPointerArg(0);
        if (tv != null) {
            TimeVal64 timeVal = new TimeVal64(tv);
            timeVal.tv_sec = tv_sec;
            timeVal.tv_usec = tv_usec;
            timeVal.pack();
        }

        if (log.isDebugEnabled()) {
            log.debug("gettimeofday tv_sec={}, tv_usec={}", tv_sec, tv_usec);
        }
        return tv_sec;
    }

    private int writev(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        Pointer iov = context.getPointerArg(1);
        int iovcnt = context.getIntArg(2);
        if (!isBufferCount(iovcnt)) {
            return -UnixEmulator.EINVAL;
        }
        byte[] data = gather(emulator, iov, iovcnt);
        if (log.isDebugEnabled()) {
            Inspector.inspect(data, "writev fd=" + fd + ", iov=" + iov + ", iovcnt=" + iovcnt);
        }

        FileIO file = fdMap.get(fd);
        return file == null ? -UnixEmulator.EBADF : write(emulator, file, data); // one write of all of it
    }

    private static final int SYSTEM_CLOCK = 0; // since the device has started
    private static final int CALENDAR_CLOCK = 1;

    private static String getClockName(int clock_id) {
        switch (clock_id) {
            case SYSTEM_CLOCK:
                return "system clock";
            case CALENDAR_CLOCK:
                return "calendar clock";
            default:
                throw new UnsupportedOperationException("clock_id=" + clock_id);
        }
    }

    private long mach_absolute_time() {
        long nanoTime = System.nanoTime();
        if (log.isDebugEnabled()) {
            log.debug("mach_absolute_time nanoTime={}", nanoTime);
        }
        return nanoTime;
    }

    private int close_NOCANCEL(Emulator<?> emulator) {
        Backend backend = emulator.getBackend();
        int fd = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).intValue();
        if (log.isDebugEnabled()) {
            log.debug("close_NOCANCEL fd={}", fd);
        }

        return close(emulator, fd);
    }

    private int read_NOCANCEL(Emulator<?> emulator, int offset) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(offset);
        Pointer buffer = context.getPointerArg(offset + 1);
        int count = context.getIntArg(offset + 2);
        if (log.isDebugEnabled()) {
            log.debug("read_NOCANCEL fd={}, buffer={}, count={}, LR={}", fd, buffer, count, context.getLRPointer());
        }
        return read(emulator, fd, buffer, count);
    }

    private int getpid(Emulator<?> emulator) {
        int pid = emulator.getPid();
        log.debug("getpid pid={}", pid);
        return pid;
    }

    private int sendto(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer buf = context.getPointerArg(1);
        int len = context.getIntArg(2);
        int flags = context.getIntArg(3);
        Pointer dest_addr = context.getPointerArg(4);
        int addrlen = context.getIntArg(5);

        return sendto(emulator, sockfd, buf, len, flags, dest_addr, addrlen);
    }

    private int recvfrom(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return recvfrom(emulator, context.getIntArg(0), context.getPointerArg(1), context.getIntArg(2), context.getIntArg(3), context.getPointerArg(4), context.getPointerArg(5));
    }

    /**
     * The fields of a struct msghdr.
     */
    private static final int MSG_NAME = 0, MSG_NAMELEN = 8, MSG_IOV = 0x10, MSG_IOVLEN = 0x18, MSG_CONTROL = 0x20, MSG_CONTROLLEN = 0x28, MSG_FLAGS = 0x2c;

    private static final int MAX_CONTROL_SIZE = 1030; // the kernel makes a pointer of each descriptor, and has 2048 bytes for them

    private int sendmsg(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer msg = context.getPointerArg(1);
        int flags = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("sendmsg sockfd={}, msg={}, flags=0x{}", sockfd, msg, Integer.toHexString(flags));
        }
        int iovlen = msg.getInt(MSG_IOVLEN);
        if (!isBufferCount(iovlen)) {
            return -UnixEmulator.EMSGSIZE;
        }
        DarwinFileIO file = fdMap.get(sockfd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        if (!file.isSocket()) {
            return -UnixEmulator.ENOTSOCK;
        }
        byte[] data = gather(emulator, msg.getPointer(MSG_IOV), iovlen);
        if (log.isDebugEnabled()) {
            Inspector.inspect(data, "sendmsg file=" + file + ", msg=" + msg);
        }
        Pointer name = msg.getPointer(MSG_NAME);
        int namelen = msg.getInt(MSG_NAMELEN);
        Pointer control = msg.getPointer(MSG_CONTROL);
        if (control == null) {
            return sendto(emulator, file, data, flags, name, namelen);
        }
        int controllen = msg.getInt(MSG_CONTROLLEN);
        if (controllen < SocketIO.CMSGHDR_SIZE || controllen > MAX_CONTROL_SIZE) {
            return -UnixEmulator.EINVAL;
        }
        SocketIO socket = (SocketIO) file;
        byte[][] message = {control.getByteArray(0, controllen)};
        return waitToWrite(emulator, createWriteWaiter(emulator, socket, data, flags, (rest, dontWait) -> {
            int written = socket.sendMessage(rest, message[0], dontWait ? flags | SocketIO.MSG_DONTWAIT : flags, name, namelen);
            if (written >= 0) {
                message[0] = null; // it goes with the first part of the data
            }
            return written;
        }));
    }

    private int recvmsg(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer msg = context.getPointerArg(1);
        int flags = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("recvmsg sockfd={}, msg={}, flags=0x{}", sockfd, msg, Integer.toHexString(flags));
        }
        Pointer iov = msg.getPointer(MSG_IOV);
        int iovlen = msg.getInt(MSG_IOVLEN);
        if (!isBufferCount(iovlen)) {
            return -UnixEmulator.EMSGSIZE;
        }
        DarwinFileIO file = fdMap.get(sockfd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        if (!file.isSocket()) {
            return -UnixEmulator.ENOTSOCK;
        }
        SocketIO socket = (SocketIO) file;
        int capacity = getCapacity(emulator, iov, iovlen);
        Pointer name = msg.getPointer(MSG_NAME);
        Pointer namelen = name == null ? null : msg.share(MSG_NAMELEN);
        Memory buffer = new Memory(Math.max(capacity, 1));
        byte[][] control = new byte[1][];
        return receive(emulator, socket, capacity, flags, offset -> {
            int size = socket.receiveMessage(buffer.share(offset), capacity - offset, flags, name, namelen);
            if (control[0] == null) {
                control[0] = socket.getReceivedControl();
            }
            return size;
        }, size -> {
            if (size >= 0) {
                scatter(emulator, iov, iovlen, buffer, size);
                msg.setInt(MSG_FLAGS, flags | (size > capacity ? SocketIO.MSG_TRUNC : 0) | writeControl(msg, control[0]));
            }
            return Math.min(size, capacity);
        });
    }

    /**
     * Gives the guest as much of a control message as it has space for.
     *
     * @param msg     the struct msghdr
     * @param control null for none
     * @return the flag that tells of less than all of it, or 0
     */
    private static int writeControl(Pointer msg, byte[] control) {
        Pointer buffer = msg.getPointer(MSG_CONTROL);
        int size = control == null || buffer == null ? 0 : Math.min(msg.getInt(MSG_CONTROLLEN), control.length);
        if (size > 0) {
            buffer.write(0, control, 0, size);
        }
        msg.setInt(MSG_CONTROLLEN, size);
        return size > 0 && size < control.length ? SocketIO.MSG_CTRUNC : 0;
    }

    private int setsockopt(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return setsockopt(context.getIntArg(0), context.getIntArg(1), context.getIntArg(2), context.getPointerArg(3), context.getIntArg(4));
    }

    private int getsockopt(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return getsockopt(context.getIntArg(0), context.getIntArg(1), context.getIntArg(2), context.getPointerArg(3), context.getPointerArg(4));
    }

    private int ioctl(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        long request = context.getLongArg(1);
        long argp = context.getLongArg(2);
        if (log.isDebugEnabled()) {
            log.debug("ioctl fd={}, request=0x{}, argp=0x{}", fd, Long.toHexString(request), Long.toHexString(argp));
        }
        FileIO file = fdMap.get(fd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        int ret = file.ioctl(emulator, request, argp);
        return ret == -1 ? -UnixEmulator.ENOTTY : ret;
    }

    private int connect(Emulator<?> emulator, int offset) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(offset);
        Pointer addr = context.getPointerArg(offset + 1);
        int addrlen = context.getIntArg(offset + 2);
        return connect(emulator, sockfd, addr, addrlen);
    }

    private int sigaction(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int signum = context.getIntArg(0);
        Pointer act = context.getPointerArg(1);
        Pointer oldact = context.getPointerArg(2);
        return sigaction(emulator, signum, act, oldact);
    }

    private int fcntl(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        int cmd = context.getIntArg(1);
        long arg = context.getLongArg(2);
        return fcntl(emulator, fd, cmd, arg);
    }

    private int fsync(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        if (log.isDebugEnabled()) {
            log.debug("fsync fd={}", fd);
        }
        return 0;
    }

    private long mmap(Emulator<?> emulator) {
        Arm64RegisterContext context = emulator.getContext();
        UnidbgPointer addr = context.getXPointer(0);
        int length = context.getXInt(1);
        int prot = context.getXInt(2);
        int flags = context.getXInt(3);
        int fd = context.getXInt(4);
        long offset = context.getXLong(5);

        int tag = fd >>> 24;
        if (tag != 0) {
            fd = -1;
        }

        boolean warning = length >= 0x10000000;
        long base = emulator.getMemory().mmap2(addr == null ? 0 : addr.peer, length, prot, flags, fd, offset);
        String msg = "mmap addr=" + addr + ", base=0x" + Long.toHexString(base) + ", length=" + length + ", prot=0x" + Integer.toHexString(prot) + ", flags=0x" + Integer.toHexString(flags) + ", fd=" + fd + ", offset=" + offset + ", tag=" + tag + ", LR=" + context.getLRPointer();
        if (log.isDebugEnabled() || warning) {
            if (warning) {
                log.warn(msg);
            } else {
                log.debug(msg);
            }
        } else if (LoggerFactory.getLogger("com.github.unidbg.ios.malloc").isDebugEnabled()) {
            log.debug(msg);
        }
        return base;
    }

    private int socket(Emulator<DarwinFileIO> emulator, int offset) {
        RegisterContext context = emulator.getContext();
        int domain = context.getIntArg(offset);
        int type = context.getIntArg(offset + 1) & 0x7ffff;
        int protocol = context.getIntArg(offset + 2);
        if (log.isDebugEnabled()) {
            log.debug("socket domain={}, type={}, protocol={}", domain, type, protocol);
        }

        if (domain == SocketIO.AF_LOCAL) {
            return localSocket(emulator, type, protocol);
        }
        if (domain == SocketIO.AF_SYSTEM && type == SocketIO.SOCK_DGRAM && protocol == ControlSocket.SYSPROTO_CONTROL) {
            return addFileIO(new ControlSocket());
        }
        if (protocol == SocketIO.IPPROTO_ICMP) {
            throw new UnsupportedOperationException();
        }

        switch (domain) {
            case SocketIO.AF_UNSPEC:
                throw new UnsupportedOperationException();
            case AF_INET:
            case SocketIO.AF_INET6:
                switch (type) {
                    case SocketIO.SOCK_STREAM:
                        return addFileIO(new TcpSocket(emulator, (short) domain));
                    case SocketIO.SOCK_DGRAM:
                        try {
                            return addFileIO(new UdpSocket(emulator, (short) domain));
                        } catch (UnsupportedOperationException e) {
                            log.debug("The host has no IPv6", e);
                            return -UnixEmulator.EAFNOSUPPORT;
                        }
                    case SocketIO.SOCK_RAW:
                        throw new UnsupportedOperationException();
                }
                break;
        }
        throw new UnsupportedOperationException("socket domain=" + domain + ", type=" + type + ", protocol=" + protocol);
    }

    private int write(Emulator<?> emulator, int offset) {
        RegisterContext context = emulator.getContext();
        return write(emulator, context.getIntArg(offset), context.getPointerArg(offset + 1), context.getIntArg(offset + 2));
    }

    private int mprotect(Emulator<?> emulator) {
        Backend backend = emulator.getBackend();
        long address = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
        long length = backend.reg_read(Arm64Const.UC_ARM64_REG_X1).longValue();
        int prot = backend.reg_read(Arm64Const.UC_ARM64_REG_X2).intValue();
        long pageSize = emulator.getPageSize();
        long alignedAddress = address / pageSize * pageSize;
        long offset = address - alignedAddress;

        long alignedLength = ARM.alignSize(length + offset, pageSize);
        if (log.isDebugEnabled()) {
            log.debug("mprotect address=0x{}, alignedAddress=0x{}, offset={}, length={}, alignedLength={}, prot=0x{}", Long.toHexString(address), Long.toHexString(alignedAddress), offset, length, alignedLength, Integer.toHexString(prot));
        }
        return emulator.getMemory().mprotect(alignedAddress, (int) alignedLength, prot);
    }

    @Override
    protected DarwinFileIO createByteArrayFileIO(String pathname, int oflags, byte[] data) {
        return new ByteArrayFileIO(oflags, pathname, data);
    }

    @Override
    protected DarwinFileIO createDriverFileIO(Emulator<?> emulator, int oflags, String pathname) {
        return DriverFileIO.create(emulator, oflags, pathname);
    }
}
