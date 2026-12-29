package com.github.unidbg.ios;

import com.dd.plist.NSDictionary;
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
import com.github.unidbg.arm.backend.MemoryAccessException;
import com.github.unidbg.arm.context.Arm64RegisterContext;
import com.github.unidbg.arm.context.EditableArm64RegisterContext;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.DarwinFileSystem;
import com.github.unidbg.file.ios.DarwinInode;
import com.github.unidbg.file.ios.RegularFileIO;
import com.github.unidbg.ios.file.ByteArrayFileIO;
import com.github.unidbg.ios.file.ControlSocket;
import com.github.unidbg.ios.file.DriverFileIO;
import com.github.unidbg.ios.file.RouteSocket;
import com.github.unidbg.ios.file.SocketIO;
import com.github.unidbg.ios.file.TcpSocket;
import com.github.unidbg.ios.file.UdpSocket;
import com.github.unidbg.ios.kevent.KEventFormat;
import com.github.unidbg.ios.kevent.MessageArea;
import com.github.unidbg.ios.kevent.Workloop;
import com.github.unidbg.ios.kevent.WorkloopKnote;
import com.github.unidbg.ios.mach.Mach;
import com.github.unidbg.ios.mach.MachMessage;
import com.github.unidbg.ios.mach.MachPort;
import com.github.unidbg.ios.mach.MemoryEntry;
import com.github.unidbg.ios.mach.MessageCall;
import com.github.unidbg.ios.mach.SemaphorePort;
import com.github.unidbg.ios.mach.ThreadPort;
import com.github.unidbg.ios.mach.TimerPort;
import com.github.unidbg.ios.mach.VoucherPort;
import com.github.unidbg.ios.struct.kernel.AslServerMessageRequest;
import com.github.unidbg.ios.struct.kernel.ClockGetTimeReply;
import com.github.unidbg.ios.struct.kernel.DyldCacheHeader;
import com.github.unidbg.ios.struct.kernel.HostGetClockServiceReply;
import com.github.unidbg.ios.struct.kernel.HostGetClockServiceRequest;
import com.github.unidbg.ios.struct.kernel.IOServiceAddNotificationRequest;
import com.github.unidbg.ios.struct.kernel.IOServiceGetMatchingServiceRequest;
import com.github.unidbg.ios.struct.kernel.MachMsgHeader;
import com.github.unidbg.ios.struct.kernel.MachPortOptions;
import com.github.unidbg.ios.struct.kernel.MachPortReply;
import com.github.unidbg.ios.struct.kernel.MachTimebaseInfo;
import com.github.unidbg.ios.struct.kernel.MachVmMapReply;
import com.github.unidbg.ios.struct.kernel.MachVmMapRequest;
import com.github.unidbg.ios.struct.kernel.MakeMemoryEntryReply;
import com.github.unidbg.ios.struct.kernel.MakeMemoryEntryRequest;
import com.github.unidbg.ios.struct.kernel.ProcBsdShortInfo;
import com.github.unidbg.ios.struct.kernel.Pthread;
import com.github.unidbg.ios.struct.kernel.Pthread64;
import com.github.unidbg.ios.struct.kernel.PthreadRegistrationData;
import com.github.unidbg.ios.struct.kernel.PurgableControlReply;
import com.github.unidbg.ios.struct.kernel.PurgableControlRequest;
import com.github.unidbg.ios.struct.kernel.RUsage64;
import com.github.unidbg.ios.struct.kernel.SemaphoreCreateReply;
import com.github.unidbg.ios.struct.kernel.SemaphoreCreateRequest;
import com.github.unidbg.ios.struct.kernel.SemaphoreDestroyRequest;
import com.github.unidbg.ios.struct.kernel.Stat64;
import com.github.unidbg.ios.struct.kernel.TaskGetExceptionPortsReply;
import com.github.unidbg.ios.struct.kernel.TaskGetExceptionPortsRequest;
import com.github.unidbg.ios.struct.kernel.TaskGetSpecialPortReply;
import com.github.unidbg.ios.struct.kernel.TaskGetSpecialPortRequest;
import com.github.unidbg.ios.struct.kernel.TaskSetExceptionPortsReply;
import com.github.unidbg.ios.struct.kernel.TaskSetExceptionPortsRequest;
import com.github.unidbg.ios.struct.kernel.ThreadPolicyRequest;
import com.github.unidbg.ios.struct.kernel.VmCopy64Request;
import com.github.unidbg.ios.struct.kernel.VmCopyReply;
import com.github.unidbg.ios.struct.kernel.VmReadOverwriteReply;
import com.github.unidbg.ios.struct.kernel.VmReadOverwriteRequest;
import com.github.unidbg.ios.struct.kernel.VmRegion64Reply;
import com.github.unidbg.ios.struct.kernel.VmRegion64Request;
import com.github.unidbg.ios.struct.kernel.VmRegionRecurse64Reply;
import com.github.unidbg.ios.struct.kernel.VmRegionRecurse64Request;
import com.github.unidbg.ios.struct.sysctl.*;
import com.github.unidbg.ios.thread.SequenceWaiter;
import com.github.unidbg.ios.thread.WorkqueueThread;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.pointer.UnidbgStructure;
import com.github.unidbg.thread.GuestProcess;
import com.github.unidbg.thread.PopContextException;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadContextSwitchException;
import com.github.unidbg.unix.MappedMemory;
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
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;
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
            int instruction = pc.getInt(0);
            handleBreakpoint(emulator, backend, pc, instruction >> 5 & 0xffff, Arm64Svc.isBrk(instruction));
            return;
        }
        checkSyscall(emulator, backend, intno, pc);

        int NR = backend.reg_read(Arm64Const.UC_ARM64_REG_X16).intValue();
        Throwable exception;
        long[] arguments = null; // those of syscall(number, ...), which come after the number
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
            if (syscalls.isEmpty()) {
                addSyscalls(emulator);
            }

            ((MachOLoader) emulator.getMemory()).takeSyscallErrno(); // none of this call yet
            if (NR == 0) {
                NR = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).intValue();
                arguments = shiftArguments(backend);
            }

            if (cancellation.endsCall(getThreadId(emulator)) && cancellation.isCancellationPoint(NR)) {
                returnResult(emulator, -UnixEmulator.EINTR);
                return;
            }
            if (handleSyscall(emulator, NR)) {
                return;
            }

            switch (NR) {
                case -3:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, MachTime.now());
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
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, mach_msg2_trap(emulator));
                    return;
                case -59: // swtch_pri
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, swtch_pri(emulator));
                    return;
                case -61:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, thread_switch(emulator));
                    return;
                case -63: { // mach_vm_reclaim_update_kernel_accounting_trap
                    RegisterContext context = emulator.getContext();
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getMessenger(emulator).getTaskRequests().updateReclaimed(context.getPointerArg(1), context.getPointerArg(2)));
                    return;
                }
                case -89:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _mach_timebase_info(emulator));
                    return;
                case -91: // mk_timer_create
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _mk_timer_create());
                    return;
                case -92: // mk_timer_destroy
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _mk_timer_destroy(emulator));
                    return;
                case -93: { // mk_timer_arm
                    RegisterContext context = emulator.getContext();
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _mk_timer_arm(context.getIntArg(0), context.getLongArg(1)));
                    return;
                }
                case -95: { // mk_timer_arm_leeway, which may be late, but is not here, whatever its flags say
                    RegisterContext context = emulator.getContext();
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _mk_timer_arm(context.getIntArg(0), context.getLongArg(2)));
                    return;
                }
                case -94: // mk_timer_cancel
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _mk_timer_cancel(emulator));
                    return;
                case 1:
                    exit(emulator);
                    return;
                case 2:
                    returnResult(emulator, fork(emulator));
                    return;
                case 4:
                    returnResult(emulator, write(emulator));
                    return;
                case 6:
                    returnResult(emulator, close(emulator));
                    return;
                case 9:
                    returnResult(emulator, link(emulator));
                    return;
                case 10:
                    returnResult(emulator, unlink(emulator));
                    return;
                case 12:
                    returnResult(emulator, chdir(emulator));
                    return;
                case 13:
                    returnResult(emulator, fchdir(emulator));
                    return;
                case 15:
                    returnResult(emulator, chmod(emulator, toPath(emulator)));
                    return;
                case 16:
                    returnResult(emulator, chown(emulator, toPath(emulator)));
                    return;
                case 20:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getpid(emulator));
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
                    returnResult(emulator, access(emulator));
                    return;
                case 34:
                    returnResult(emulator, chflags(emulator, toPath(emulator)));
                    return;
                case 35:
                    returnResult(emulator, chflags(emulator, toOpenFile(emulator)));
                    return;
                case 37:
                    returnResult(emulator, kill(emulator));
                    return;
                case 41:
                    returnResult(emulator, dup(emulator));
                    return;
                case 42:
                    int[] fds = pipe(emulator);
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, fds[0]);
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X1, fds[1]);
                    return;
                case 46:
                    returnResult(emulator, sigaction(emulator));
                    return;
                case 48:
                    returnResult(emulator, sigprocmask(emulator));
                    return;
                case 52:
                    returnResult(emulator, sigpending(emulator));
                    return;
                case 53:
                    returnResult(emulator, sigaltstack(emulator));
                    return;
                case 54:
                    returnResult(emulator, ioctl(emulator));
                    return;
                case 57:
                    returnResult(emulator, symlink(emulator));
                    return;
                case 58:
                    returnResult(emulator, readlink(emulator));
                    return;
                case 60:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, umask(emulator));
                    return;
                case 73:
                    returnResult(emulator, munmap(emulator));
                    return;
                case 74:
                    returnResult(emulator, mprotect(emulator));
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
                case 97:
                    returnResult(emulator, socket(emulator));
                    return;
                case 98:
                case 409: // connect_nocancel
                    returnResult(emulator, connect(emulator));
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
                    returnResult(emulator, chown(emulator, toOpenFile(emulator)));
                    return;
                case 124:
                    returnResult(emulator, chmod(emulator, toOpenFile(emulator)));
                    return;
                case 128:
                    returnResult(emulator, rename(emulator));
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
                    returnResult(emulator, mkdir(emulator));
                    return;
                case 137:
                    returnResult(emulator, rmdir(emulator));
                    return;
                case 138:
                    returnResult(emulator, utimes(emulator, toPath(emulator)));
                    return;
                case 139:
                    returnResult(emulator, utimes(emulator, toOpenFile(emulator)));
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
                case 186: // thread_selfcounts
                    if (emulator.getContext().getIntArg(0) == THREAD_COUNTS_CPI) {
                        returnResult(emulator, -DarwinSyscall.ENOTSUP); // the processor does not count instructions and cycles
                        return;
                    }
                    break;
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
                    returnResult(emulator, sysctl(emulator));
                    return;
                case 274:
                    returnResult(emulator, sysctlbyname(emulator));
                    return;
                case 216:
                    returnResult(emulator, open_dprotected_np(emulator, AT_FDCWD, 0));
                    return;
                case 218: // openat_dprotected_np
                    returnResult(emulator, open_dprotected_np(emulator, emulator.getContext().getIntArg(0), 1));
                    return;
                case 191:
                    returnResult(emulator, pathconf(emulator, toPath(emulator)));
                    return;
                case 192:
                    returnResult(emulator, pathconf(emulator, toOpenFile(emulator)));
                    return;
                case 220:
                    returnResult(emulator, getattrlist(emulator, toAttributesPath(emulator)));
                    return;
                case 221:
                    returnResult(emulator, setattrlist(emulator, toAttributesPath(emulator)));
                    return;
                case 427:
                    returnResult(emulator, fsgetpath(emulator));
                    return;
                case 222:
                    returnResult(emulator, getdirentriesattr(emulator));
                    return;
                case 228:
                    returnResult(emulator, getattrlist(emulator, toOpenFile(emulator)));
                    return;
                case 229:
                    returnResult(emulator, setattrlist(emulator, toOpenFile(emulator)));
                    return;
                case 230:
                case 417: // poll_nocancel
                    returnResult(emulator, poll(emulator));
                    return;
                case 234:
                    returnResult(emulator, getxattr(emulator, toXattrPath(emulator, 5)));
                    return;
                case 235:
                    returnResult(emulator, getxattr(emulator, toOpenFile(emulator)));
                    return;
                case 236:
                    returnResult(emulator, setxattr(emulator, toXattrPath(emulator, 5)));
                    return;
                case 237:
                    returnResult(emulator, setxattr(emulator, toOpenFile(emulator)));
                    return;
                case 238:
                    returnResult(emulator, removexattr(emulator, toXattrPath(emulator, 2)));
                    return;
                case 239:
                    returnResult(emulator, removexattr(emulator, toOpenFile(emulator)));
                    return;
                case 240:
                    returnResult(emulator, listxattr(emulator, toXattrPath(emulator, 3)));
                    return;
                case 241:
                    returnResult(emulator, listxattr(emulator, toOpenFile(emulator)));
                    return;
                case 266:
                    returnResult(emulator, shm_open(emulator));
                    return;
                case 282:
                    returnResult(emulator, chmodx_np(emulator, toPath(emulator)));
                    return;
                case 283:
                    returnResult(emulator, chmodx_np(emulator, toOpenFile(emulator)));
                    return;
                case 284:
                    returnResult(emulator, accessx_np(emulator));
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
                case 334:
                    returnResult(emulator, semwait_signal(emulator));
                    return;
                case 336:
                    returnResult(emulator, proc_info(emulator));
                    return;
                case 338:
                    returnResult(emulator, stat64(emulator));
                    return;
                case 339:
                    returnResult(emulator, fstat(emulator));
                    return;
                case 190: // which has the smaller inode numbers
                case 340:
                    returnResult(emulator, lstat(emulator));
                    return;
                case 341:
                    returnResult(emulator, withoutAcl(emulator, stat64(emulator)));
                    return;
                case 342:
                    returnResult(emulator, withoutAcl(emulator, lstat(emulator)));
                    return;
                case 343:
                    returnResult(emulator, withoutAcl(emulator, fstat(emulator)));
                    return;
                case 344:
                    returnResult(emulator, getdirentries64(emulator));
                    return;
                case 345:
                    returnResult(emulator, statfs64(emulator));
                    return;
                case 346:
                    returnResult(emulator, fstatfs64(emulator));
                    return;
                case 347:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getfsstat64(emulator));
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
                case 364:
                    returnResult(emulator, lchown(emulator));
                    return;
                case 366:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, bsdthread_register(emulator));
                    return;
                case 367:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, _workq_open(emulator));
                    return;
                case 368:
                    returnResult(emulator, _workq_kernreturn(emulator));
                    return;
                case 369:
                    returnResult(emulator, kevent(emulator, true));
                    return;
                case 372:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, thread_selfid(emulator));
                    return;
                case 374:
                    returnResult(emulator, kevent_qos(emulator));
                    return;
                case 375:
                    returnResult(emulator, kevent_id(emulator));
                    return;
                case 381:
                    sandbox_ms(emulator);
                    returnResult(emulator, 0);
                    return;
                case 3:
                case 396:
                    returnResult(emulator, read_NOCANCEL(emulator));
                    return;
                case 397:
                    returnResult(emulator, write_NOCANCEL(emulator));
                    return;
                case 5:
                case 398:
                    returnResult(emulator, open_NOCANCEL(emulator));
                    return;
                case 399:
                    returnResult(emulator, close_NOCANCEL(emulator));
                    return;
                case 423:
                    returnResult(emulator, semwait_signal(emulator));
                    return;
                case 428:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, audit_session_self());
                    return;
                case 447:
                    returnResult(emulator, connectx(emulator));
                    return;
                case 461:
                    returnResult(emulator, getattrlistbulk(emulator));
                    return;
                case 463:
                case 464: // openat_nocancel
                    returnResult(emulator, openat(emulator));
                    return;
                case 465:
                    returnResult(emulator, renameat(emulator));
                    return;
                case 466:
                    returnResult(emulator, faccessat(emulator));
                    return;
                case 467:
                    returnResult(emulator, fchmodat(emulator));
                    return;
                case 468:
                    returnResult(emulator, fchownat(emulator));
                    return;
                case 470:
                    returnResult(emulator, fstatat64(emulator));
                    return;
                case 471:
                    returnResult(emulator, linkat(emulator));
                    return;
                case 472:
                    returnResult(emulator, unlinkat(emulator));
                    return;
                case 473:
                    returnResult(emulator, readlinkat(emulator));
                    return;
                case 474:
                    returnResult(emulator, symlinkat(emulator));
                    return;
                case 475:
                    returnResult(emulator, mkdirat(emulator));
                    return;
                case 460: {
                    int version = getKernelVersion(emulator);
                    if (version == 8 || version == 9) { // iOS 7 does not have it, and the libraries of the later ones have necp_open instead
                        returnResult(emulator, necp_match_policy(emulator, version));
                        return;
                    }
                    break;
                }
                case 476:
                    returnResult(emulator, getattrlistat(emulator));
                    return;
                case 478:
                    returnResult(emulator, bsdthread_ctl(emulator));
                    return;
                case 483:
                    returnResult(emulator, csrctl(emulator));
                    return;
                case 482: // thread_selfusage
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, MachTime.toTicks(emulator.getThreadDispatcher().getRunNanos(emulator.get(Task.TASK_KEY))));
                    return;
                case 499: // work_interval_ctl
                    if (emulator.getContext().getIntArg(0) == WORK_INTERVAL_OPERATION_CREATE2) {
                        returnResult(emulator, -UnixEmulator.EPERM); // an app has no com.apple.private.kernel.work-interval
                        return;
                    }
                    break;
                case 501:
                    returnResult(emulator, necp_open(emulator));
                    return;
                case 502:
                    returnResult(emulator, necp_client_action(emulator));
                    return;
                case 515:
                    ThreadLocks.returnWordResult(emulator, emulator.getContext().getIntArg(0), ulock_wait(emulator, TimeUnit.MICROSECONDS.toNanos(Integer.toUnsignedLong(emulator.getContext().getIntArg(3)))));
                    return;
                case 516:
                    ThreadLocks.returnWordResult(emulator, emulator.getContext().getIntArg(0), ulock_wake(emulator));
                    return;
                case 524:
                    returnResult(emulator, setattrlistat(emulator));
                    return;
                case 544:
                    ThreadLocks.returnWordResult(emulator, emulator.getContext().getIntArg(0), ulock_wait(emulator, emulator.getContext().getLongArg(3)));
                    return;
                case 0x80000000:
                    NR = backend.reg_read(Arm64Const.UC_ARM64_REG_X3).intValue();
                    if (handleMachineDependentSyscall(emulator, NR)) {
                        return;
                    }
                    throw new UnsupportedOperationException("machine dependent call " + NR);
                default:
                    break;
            }
            if (!handleOtherSyscall(emulator, NR)) {
                rejectSyscall(emulator, NR);
            }
            return;
        } catch (StopEmulatorException e) {
            backend.emu_stop();
            return;
        } catch (LongJumpException e) {
            backend.emu_stop();
            cancellation.onWait(getThreadId(emulator), cancellation.isCancellationPoint(NR) || (NR == 515 || NR == 544) && isCancellationPoint(emulator.getContext().getIntArg(0)));
            throw e;
        } catch (MemoryAccessException e) {
            if (swi == DARWIN_SWI_SYSCALL && NR > 0) {
                returnBadAddress(emulator, NR, e);
                return;
            }
            backend.emu_stop();
            exception = e;
        } catch (Throwable e) {
            backend.emu_stop();
            exception = e;
        } finally {
            if (arguments != null) {
                restoreArguments(backend, arguments);
            }
        }

        log.warn("handleInterrupt intno={}, NR={}, svcNumber=0x{}, PC={}", intno, NR, Integer.toHexString(swi), pc, exception);
        if (log.isDebugEnabled() || LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
            createBreaker(emulator).debug("Unhandled syscall NR=" + NR + " at " + pc);
        }

        if (exception instanceof RuntimeException) {
            throw (RuntimeException) exception;
        }
    }

    private static final int[] ARGUMENT_REGISTERS = {
            Arm64Const.UC_ARM64_REG_X0, Arm64Const.UC_ARM64_REG_X1, Arm64Const.UC_ARM64_REG_X2, Arm64Const.UC_ARM64_REG_X3,
            Arm64Const.UC_ARM64_REG_X4, Arm64Const.UC_ARM64_REG_X5, Arm64Const.UC_ARM64_REG_X6, Arm64Const.UC_ARM64_REG_X7
    };

    /**
     * Puts the arguments of syscall(number, ...) where the call that has the number takes them from.
     *
     * @return what the registers from X1 on had
     */
    private static long[] shiftArguments(Backend backend) {
        long[] arguments = new long[ARGUMENT_REGISTERS.length - 1];
        for (int i = 0; i < arguments.length; i++) {
            arguments[i] = backend.reg_read(ARGUMENT_REGISTERS[i + 1]).longValue();
            backend.reg_write(ARGUMENT_REGISTERS[i], arguments[i]);
        }
        return arguments;
    }

    /**
     * Leaves X0 and X1 as they are, which have what the call returns.
     */
    private static void restoreArguments(Backend backend, long[] arguments) {
        for (int i = 1; i < arguments.length; i++) {
            backend.reg_write(ARGUMENT_REGISTERS[i + 1], arguments[i]);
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

    private static final int RUSAGE_SELF = 0;

    private long getrusage(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int who = context.getIntArg(0);
        Pointer r_usage = context.getPointerArg(1);
        RUsage64 usage64 = new RUsage64(r_usage);
        long micros = who == RUSAGE_SELF ? TimeUnit.NANOSECONDS.toMicros(emulator.getThreadDispatcher().getRunNanos()) : 0;
        usage64.ru_utime.tv_sec = micros / 1000000;
        usage64.ru_utime.tv_usec = micros % 1000000;
        usage64.ru_maxrss = who == RUSAGE_SELF ? getMessenger(emulator).getTaskRequests().getResidentPeak() : 0;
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

    // see https://fergofrog.com/code/cbowser/xnu/BUILD/obj/EXPORT_HDRS/osfmk/kern/cs_blobs.h.html#_M/CS_VALID
    private static final int CS_OPS_STATUS = 0; /* return status */
    private static final int CS_VALID = 0x00000001; /* dynamically valid */
    private static final int CS_GET_TASK_ALLOW = 0x00000004; /* has get-task-allow entitlement */
    private static final int CS_INSTALLER = 0x00000008; /* has installer entitlement */
    private static final int CS_FORCED_LV = 0x00000010; /* library validation required by the hardened runtime */
    private static final int CS_HARD = 0x0000100; /* don't load invalid pages */
    private static final int CS_KILL = 0x0000200; /* kill process if it becomes invalid */
    private static final int CS_RESTRICT = 0x0000800; /* tell dyld to treat restricted */
    private static final int CS_ENFORCEMENT = 0x0001000; /* require enforcement */
    private static final int CS_REQUIRE_LV = 0x0002000; /* require library validation */
    private static final int CS_ENTITLEMENTS_VALIDATED = 0x0004000; /* code signature permits restricted entitlements */
    private static final int CS_RUNTIME = 0x00010000; /* apply hardened runtime policies */
    private static final int CS_LINKER_SIGNED = 0x00020000; /* automatically signed by the linker */
    private static final int CS_DYLD_PLATFORM = 0x2000000; /* dyld used to load this is a platform binary */
    private static final int CS_PLATFORM_BINARY = 0x4000000; /* this is a platform binary */
    private static final int CS_DEBUGGED = 0x10000000; /* process is currently or has previously been debugged and allowed to run with invalid pages */
    private static final int CS_SIGNED = 0x20000000; /* process has a signature (may have gone invalid) */

    private static final int CS_OPS_CDHASH = 5; /* get code directory hash */
    private static final int CS_OPS_PIDOFFSET = 6; /* get offset of active Mach-o slice */
    private static final int CS_OPS_ENTITLEMENTS_BLOB = 7; /* get entitlements blob */
    private static final int CS_OPS_IDENTITY = 11; /* get codesign identity */
    private static final int CS_OPS_DER_ENTITLEMENTS_BLOB = 16; /* get der entitlements blob */

    private static final int CSR_SYSCALL_CHECK = 0;
    private static final int CSR_SYSCALL_GET_ACTIVE_CONFIG = 1;

    /**
     * System Integrity Protection, which is on: it allows nothing of what a program may ask about.
     */
    private int csrctl(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int op = context.getIntArg(0);
        Pointer config = context.getPointerArg(1);
        switch (op) {
            case CSR_SYSCALL_CHECK:
                log.debug("csrctl check config=0x{}", Integer.toHexString(config.getInt(0)));
                return -UnixEmulator.EPERM;
            case CSR_SYSCALL_GET_ACTIVE_CONFIG:
                config.setInt(0, 0);
                return 0;
            default:
                throw new UnsupportedOperationException("csrctl op=" + op);
        }
    }

    private int getSigningStatus(Emulator<?> emulator) {
        if (!isHostSystem(emulator)) {
            return CS_VALID | CS_HARD | CS_RESTRICT | CS_ENFORCEMENT | CS_REQUIRE_LV | CS_ENTITLEMENTS_VALIDATED | CS_DYLD_PLATFORM | CS_PLATFORM_BINARY | CS_SIGNED;
        }
        // what macOS 27.2 tells programs that are not its own
        int flags = CS_VALID | CS_KILL | CS_DYLD_PLATFORM | CS_SIGNED;
        int signature = ((MachOLoader) emulator.getMemory()).executableModule.getSigningFlags();
        if ((signature & CS_RUNTIME) != 0) {
            flags |= CS_FORCED_LV | CS_HARD | CS_ENFORCEMENT;
        }
        return flags | signature & (CS_RUNTIME | CS_LINKER_SIGNED);
    }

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
            addr.setInt(0, getSigningStatus(emulator));
            return 0;
        } else if (op == CS_OPS_CDHASH) {
            if (length != MachOModule.CS_CDHASH_LEN) {
                return -UnixEmulator.EINVAL;
            }
            MachOModule program = ((MachOLoader) emulator.getMemory()).executableModule;
            byte[] hash = program == null ? null : program.getCodeDirectoryHash();
            if (hash == null) {
                return -EBADEXEC;
            }
            addr.write(0, hash, 0, hash.length);
            return 0;
        } else if (op == CS_OPS_PIDOFFSET) {
            addr.setLong(0, ((MachOLoader) emulator.getMemory()).getProgramOffset());
            return 0;
        } else if (op == CS_OPS_ENTITLEMENTS_BLOB) {
            byte[] entitlements = getEntitlements(emulator);
            return entitlements == null ? copyBlob(0, new byte[0], addr, length) : copyBlob(CS_MAGIC_EMBEDDED_ENTITLEMENTS, entitlements, addr, length);
        } else if (op == CS_OPS_DER_ENTITLEMENTS_BLOB) {
            NSDictionary entitlements = parseEntitlements(emulator);
            return entitlements.isEmpty() ? copyBlob(0, new byte[0], addr, length) : copyBlob(CS_MAGIC_EMBEDDED_DER_ENTITLEMENTS, DerEntitlements.encode(entitlements), addr, length);
        } else if (op == CS_OPS_IDENTITY) {
            String identifier = getSigningIdentifier(emulator);
            return identifier == null ? -UnixEmulator.ENOENT : copyBlob(0, (identifier + '\0').getBytes(StandardCharsets.UTF_8), addr, length);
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
    private static final int CS_MAGIC_EMBEDDED_DER_ENTITLEMENTS = 0xfade7172;
    private static final int BLOB_HEADER_SIZE = 8; // magic and length, both big endian

    /**
     * A buffer that is too small gets a header that only has the length.
     */
    private static int copyBlob(int magic, byte[] data, Pointer addr, int size) {
        if (size < BLOB_HEADER_SIZE) {
            return -UnixEmulator.ERANGE;
        }
        ByteBuffer blob = ByteBuffer.allocate(BLOB_HEADER_SIZE + data.length);
        if (data.length > 0) { // without anything the header is empty as well
            blob.putInt(magic).putInt(blob.capacity()).put(data);
        }
        boolean fits = size >= blob.capacity();
        if (!fits) {
            blob.putInt(0, 0);
        }
        addr.write(0, blob.array(), 0, fits ? blob.capacity() : BLOB_HEADER_SIZE);
        return fits ? 0 : -UnixEmulator.ERANGE;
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
        UnidbgPointer address = context.getPointerArg(0);
        long size = context.getLongArg(1);
        if (log.isDebugEnabled()) {
            log.debug("sys_icache_invalidate address={}, size={}", address, size);
        }
        emulator.getBackend().removeJitCodeCache(address.peer, address.peer + size);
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
        int name = ports.createTimer(MachTime::now);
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

    private int _mk_timer_arm(int name, long time) {
        int result = checkTimer(name);
        log.debug("_mk_timer_arm name=0x{}, time={}, result={}", Integer.toHexString(name), time, result);
        if (result == Mach.KERN_SUCCESS) {
            ((TimerPort) Objects.requireNonNull(ports.getPort(name))).arm(time);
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
            long time = ((TimerPort) Objects.requireNonNull(ports.getPort(name))).cancel();
            if (result_time != null) {
                result_time.setLong(0, time);
            }
        }
        return result;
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
        info.denom = MachTime.DENOM;
        info.numer = MachTime.NUMER;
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
     * @return what stands for a lock of libsystem_pthread, which processes may share when it is in memory that both have
     */
    private static Object getLock(Emulator<?> emulator, UnidbgPointer lock) {
        return MappedMemory.getWord(emulator, lock.peer, true);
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
        return waitForGrant(emulator, locks.waitForMutex(getLock(emulator, mutex), mgen, flags, getLockOwner(emulator)));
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
        locks.dropMutex(getLock(emulator, mutex), ugen, flags);
        return 0;
    }

    private int psynch_cvbroad(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        UnidbgPointer cond = context.getPointerArg(0);
        long cvlsgen = context.getLongArg(1);
        if (log.isDebugEnabled()) {
            log.debug("psynch_cvbroad cond={}, cvlsgen=0x{}, cvudgen=0x{}, LR={}", cond, Long.toHexString(cvlsgen), Long.toHexString(context.getLongArg(2)), context.getLRPointer());
        }
        locks.broadcastCondition(getLock(emulator, cond), (int) cvlsgen, (int) (cvlsgen >>> 32));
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
        locks.signalCondition(getLock(emulator, cond), (int) cvlsgen, (int) (cvlsgen >>> 32), threadPort);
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
        if (mutex != null) {
            locks.dropMutex(getLock(emulator, mutex), (int) (mugen >>> 32), flags);
        }
        return waitForGrant(emulator, locks.waitForCondition(getLock(emulator, cond), (int) cvlsgen, (int) (cvlsgen >>> 32), getLockOwner(emulator), TimeUnit.SECONDS.toNanos(sec) + nsec));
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
        return waitForGrant(emulator, locks.waitForReadWriteLock(getLock(emulator, rwlock), write, lgen, sgen, getLockOwner(emulator)));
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
        locks.unlockReadWriteLock(getLock(emulator, rwlock), lgen, ugen, sgen);
        return 0;
    }

    private static final int UL_COMPARE_AND_WAIT = 1;
    private static final int UL_UNFAIR_LOCK = 2;
    private static final int UL_COMPARE_AND_WAIT64 = 5;
    private static final int ULF_WAKE_ALL = 0x100;
    private static final int ULF_WAIT_WORKQ_DATA_CONTENTION = 0x10000; // about how many threads the work queue has
    private static final int ULF_WAIT_CANCEL_POINT = 0x20000;
    private static final int ULF_WAIT_ADAPTIVE_SPIN = 0x40000; // for a moment first, while the owner of the lock runs

    /**
     * Such as that of pthread_join, for the operation of an ulock_wait.
     */
    private static boolean isCancellationPoint(int operation) {
        return (operation & ULF_WAIT_CANCEL_POINT) != 0;
    }

    /**
     * Waits while a word has a value, until it is woken. That of an os_unfair_lock is the port of the thread that has it, and has
     * its lowest bit cleared. When no other thread can run, the lock is as one whose thread has ended.
     *
     * @param nanos how long at most, 0 for as long as it takes
     */
    private int ulock_wait(Emulator<?> emulator, long nanos) {
        RegisterContext context = emulator.getContext();
        int operation = context.getIntArg(0);
        UnidbgPointer address = context.getPointerArg(1);
        long value = context.getLongArg(2);
        if (log.isDebugEnabled()) {
            log.debug("ulock_wait operation=0x{}, address={}, value=0x{}, nanos={}, LR={}", Integer.toHexString(operation), address, Long.toHexString(value), nanos, context.getLRPointer());
        }
        if (isCancellationPoint(operation) && cancellation.endsCall(getThreadId(emulator))) {
            return -UnixEmulator.EINTR;
        }
        int waited = operation & ~(ULF_WAIT_WORKQ_DATA_CONTENTION | ULF_WAIT_CANCEL_POINT | ULF_WAIT_ADAPTIVE_SPIN | ThreadLocks.ULF_NO_ERRNO);
        boolean same;
        switch (waited) {
            case UL_COMPARE_AND_WAIT:
            case UL_UNFAIR_LOCK:
                same = address.getInt(0) == (int) value;
                break;
            case UL_COMPARE_AND_WAIT64:
                same = address.getLong(0) == value;
                break;
            default:
                throw new UnsupportedOperationException("ulock_wait operation=0x" + Integer.toHexString(operation) + ", address=" + address + ", value=0x" + Long.toHexString(value) + ", nanos=" + nanos);
        }
        if (!same) {
            return 0;
        }
        return waitForGrant(emulator, locks.waitForWord(MappedMemory.getWord(emulator, address.peer, false), waited, operation, getLockOwner(emulator), nanos));
    }

    private int ulock_wake(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int operation = context.getIntArg(0);
        UnidbgPointer address = context.getPointerArg(1);
        if (log.isDebugEnabled()) {
            log.debug("ulock_wake operation=0x{}, address={}, value=0x{}, LR={}", Integer.toHexString(operation), address, Long.toHexString(context.getLongArg(2)), context.getLRPointer());
        }
        int waited = operation & ~(ULF_WAKE_ALL | ThreadLocks.ULF_NO_ERRNO);
        switch (waited) {
            case UL_COMPARE_AND_WAIT:
            case UL_UNFAIR_LOCK:
            case UL_COMPARE_AND_WAIT64:
                return locks.wakeForWord(MappedMemory.getWord(emulator, address.peer, false), waited, (operation & ULF_WAKE_ALL) != 0);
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

    private int close(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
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
        return withPath(emulator, AT_FDCWD, 0, path -> truncate(emulator, path, context.getLongArg(1)));
    }

    private int pread(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return pread(emulator, context.getIntArg(0), context.getPointerArg(1), context.getIntArg(2), context.getLongArg(3));
    }

    private int pwrite(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return pwrite(emulator, context.getIntArg(0), context.getPointerArg(1), context.getIntArg(2), context.getLongArg(3));
    }

    private int getdirentries64(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        UnidbgPointer buf = context.getPointerArg(1);
        int bufSize = context.getIntArg(2);
        Pointer basep = context.getPointerArg(3);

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

    private int stat64(Emulator<DarwinFileIO> emulator) {
        return stat64(emulator, AT_FDCWD, 0, true);
    }

    private int lstat(Emulator<DarwinFileIO> emulator) {
        return stat64(emulator, AT_FDCWD, 0, false);
    }

    private int fstatat64(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        return withFlags(context.getIntArg(3), follow -> stat64(emulator, context.getIntArg(0), 1, follow));
    }

    /**
     * @param index  of the path in the arguments, which the buffer comes after
     * @param follow whether it is what a symbolic link leads to, and not the link itself
     */
    private int stat64(Emulator<DarwinFileIO> emulator, int dirfd, int index, boolean follow) {
        Pointer statbuf = emulator.getContext().getPointerArg(index + 1);
        return withPath(emulator, dirfd, index, path -> {
            DarwinFileIO link = follow ? null : emulator.getFileSystem().getLink(path);
            int ret = link == null ? stat64(emulator, path, statbuf) : link.fstat(emulator, new Stat64(statbuf));
            log.debug("stat64 path={}, statbuf={}, follow={}, ret={}", path, statbuf, follow, ret);
            return ret;
        });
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
    private static final int PROC_PIDREGIONINFO = 7;
    private static final int PROC_PIDREGIONPATHINFO = 8;
    private static final int PROC_PIDPATHINFO = 11;
    private static final int PROC_PIDT_SHORTBSDINFO = 13;
    private static final int PROC_PIDUNIQIDENTIFIERINFO = 17;
    private static final int PROC_PIDREGIONPATHINFO2 = 22;

    private static final int PROC_UNIQUE_IDENTIFIER_INFO_SIZE = 56; // struct proc_uniqidentifierinfo

    private static final int PROC_PIDTBSDINFO = 3;
    private static final int PROC_BSD_INFO_SIZE = 136; // struct proc_bsdinfo
    private static final int INITIAL_FILES = 25; // that a process has room for

    private final long startTime = System.currentTimeMillis();

    private static int getProcessFlags(Emulator<?> emulator) {
        return isHostSystem(emulator) ? 0x404010 : 0x24090;
    }

    private byte[] createProcessInfo(Emulator<?> emulator, GuestProcess process) {
        ByteBuffer info = ByteBuffer.allocate(PROC_BSD_INFO_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        info.putInt(getProcessFlags(emulator)).putInt(process.isEnded() ? ProcBsdShortInfo.SZOMB : ProcBsdShortInfo.SRUN).putInt(0);
        info.putInt(process.getPid()).putInt(getParent(emulator, process));
        Arrays.stream(credentials.getIds()).forEach(info::putInt);
        info.putInt(0); // reserved
        byte[] name = getCommandName(emulator).getBytes(StandardCharsets.UTF_8);
        info.put(Arrays.copyOf(name, Math.min(name.length, MAXCOMLEN - 1))).position(48 + MAXCOMLEN);
        info.put(Arrays.copyOf(name, Math.min(name.length, 2 * MAXCOMLEN - 1))).position(48 + 3 * MAXCOMLEN);
        info.putInt(INITIAL_FILES).putInt(getGroup(process)).putInt(0).putInt(-1).putInt(0).putInt(0); // no terminal and no priority
        info.putLong(startTime / 1000).putLong(startTime % 1000 * 1000);
        return info.array();
    }

    private int proc_info(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int callNum = context.getIntArg(0);
        int pid = context.getIntArg(1);
        int flavor = context.getIntArg(2);
        long arg = context.getLongArg(3);
        Pointer buffer = context.getPointerArg(4);
        int bufferSize = context.getIntArg(5);

        String executable = executableBundlePath;
        if (executable == null) {
            executable = emulator.getProcessName();
        }
        GuestProcess process = emulator.getThreadDispatcher().getProcesses().find(pid);
        String msg = "proc_info callNum=" + callNum + ", pid=" + pid + ", flavor=" + flavor + ", arg=" + arg + ", buffer=" + buffer + ", bufferSize=" + bufferSize;
        if (PROC_INFO_CALL_SETCONTROL == callNum && PROC_SELFSET_THREADNAME == flavor) {
            String threadName = buffer.getString(0);
            if (log.isDebugEnabled()) {
                log.debug("{}, newName={}", msg, threadName);
            }
            getCurrentThreadPort(emulator).setThreadName(threadName);
            return 0;
        } else if (PROC_INFO_CALL_PIDINFO == callNum && PROC_PIDT_SHORTBSDINFO == flavor) {
            ProcBsdShortInfo info = new ProcBsdShortInfo(buffer);
            info.unpack();

            String processName = getCommandName(emulator);
            info.pbsi_pid = pid;
            info.pbsi_status = process != null && process.isEnded() ? ProcBsdShortInfo.SZOMB : ProcBsdShortInfo.SRUN;
            info.pbsi_comm = Arrays.copyOf(Arrays.copyOf(processName.getBytes(), DarwinSyscall.MAXCOMLEN - 1), DarwinSyscall.MAXCOMLEN);
            info.pbsi_flags = getProcessFlags(emulator);
            int[] ids = credentials.getIds();
            info.pbsi_uid = ids[0];
            info.pbsi_gid = ids[1];
            info.pbsi_ruid = ids[2];
            info.pbsi_rgid = ids[3];
            info.pbsi_svuid = ids[4];
            info.pbsi_svgid = ids[5];
            info.pbsi_rfu = 0;
            info.pbsi_pgid = process == null ? 0 : getGroup(process);
            info.pbsi_ppid = getParent(emulator, process);
            info.pack();
            if (log.isDebugEnabled()) {
                log.debug("{}, info={}", msg, info);
            }
            return info.size();
        } else if (PROC_INFO_CALL_PIDINFO == callNum && PROC_PIDTBSDINFO == flavor && process != null) {
            byte[] info = createProcessInfo(emulator, process);
            buffer.write(0, info, 0, info.length);
            return info.length;
        } else if (PROC_INFO_CALL_PIDINFO == callNum && PROC_PIDUNIQIDENTIFIERINFO == flavor && process != null) {
            byte[] uuid = ((MachOLoader) emulator.getMemory()).getProgramUUID();
            byte[] info = ByteBuffer.allocate(PROC_UNIQUE_IDENTIFIER_INFO_SIZE).order(ByteOrder.LITTLE_ENDIAN).put(uuid).putLong(pid).putLong(getParent(emulator, process)).array(); // no other process ever has these numbers
            buffer.write(0, info, 0, info.length);
            return info.length;
        } else if (PROC_INFO_CALL_PIDINFO == callNum && pid == emulator.getPid() && (flavor == PROC_PIDREGIONINFO || flavor == PROC_PIDREGIONPATHINFO || flavor == PROC_PIDREGIONPATHINFO2)) {
            return getRegionInfo(emulator, flavor, arg, buffer, bufferSize);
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

    /**
     * @return the size of what it tells of the region at the address, or of the next one
     */
    private static int getRegionInfo(Emulator<?> emulator, int flavor, long address, Pointer buffer, int bufferSize) {
        if (bufferSize < (flavor == PROC_PIDREGIONINFO ? MemoryRegions.REGION_INFO_SIZE : MemoryRegions.REGION_WITH_PATH_INFO_SIZE)) {
            return -UnixEmulator.ENOMEM;
        }
        MemoryRegions regions = new MemoryRegions(emulator);
        byte[] info = flavor == PROC_PIDREGIONINFO ? regions.getRegionInfo(address) : regions.getRegionInfoWithPath(address, flavor == PROC_PIDREGIONPATHINFO2);
        if (info == null) {
            return -UnixEmulator.EINVAL;
        }
        buffer.write(0, info, 0, info.length);
        return info.length;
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

    private static final int SANDBOX_SET_PROFILE = 0;
    private static final int SANDBOX_CHECK = 2;
    private static final int SANDBOX_CONTAINER_PATH = 4;
    private static final int SANDBOX_ISSUE_EXTENSION = 5;
    private static final int SANDBOX_CONSUME_EXTENSION = 6;
    private static final int SANDBOX_CONTAINER_EXPECTED = 67;
    private static final int SANDBOX_FILTER_PATH = 1;
    private static final int SANDBOX_FILTER_PREFERENCE_DOMAIN = 28;
    private static final int AMFI_CHECK_DYLD_POLICY = 90; // amfi_check_dyld_policy_self

    /**
     * What an app may do outside of its container.
     *
     * @param filter the path of a file, or the name of a domain of preferences
     */
    private static boolean isAllowed(String operation, int type, String filter, String container) {
        if (type == SANDBOX_FILTER_PREFERENCE_DOMAIN) { // UIKit reads this one in every app, for the key of the keyboard that starts dictation
            return "user-preference-read".equals(operation) && "com.apple.assistant.support".equals(filter);
        }
        return operation.startsWith("file-") && DarwinFileSystem.isIn(filter, container);
    }

    private void sandbox_ms(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        String policyName = context.getPointerArg(0).getString(0);
        int call = context.getIntArg(1);
        UnidbgPointer args = context.getPointerArg(2);
        if (log.isDebugEnabled()) {
            log.debug("sandbox_ms policyName={}, call={}, args={}", policyName, call, args);
        }
        String container = getContainer(emulator);
        switch (call) {
            case SANDBOX_SET_PROFILE: // for which SandboxService has given it nothing
                break;
            case SANDBOX_CHECK: { // the result, the process, the operation, the type of the filter, the filter
                Pointer operation = args.getPointer(0x10); // null to ask whether there is a sandbox
                int type = args.getInt(0x18);
                String filter = type == SANDBOX_FILTER_PATH || type == SANDBOX_FILTER_PREFERENCE_DOMAIN ? args.getPointer(0x20).getString(0) : null;
                if (verbose) {
                    System.out.printf("sandbox_check operation=%s, type=%d, filter=%s from %s%n", operation == null ? null : operation.getString(0), type, filter, context.getLRPointer());
                }
                boolean allowed = filter != null && isAllowed(Objects.requireNonNull(operation).getString(0), type, filter, container);
                args.getPointer(0).setLong(0, isSandboxed() && !allowed ? 1 : 0);
                break;
            }
            case SANDBOX_CONTAINER_PATH: // the process, its generation since iOS 13, the buffer, its size
                args.getPointer(getKernelVersion(emulator) >= 13 ? 0x10 : 8).setString(0, isSandboxed() ? container : "");
                break;
            case SANDBOX_ISSUE_EXTENSION: // its class, the type, a path, flags, the buffer for the token
                args.getPointer(0x20).setString(0, "invalid"); // what libsandbox makes itself for one that gives nothing: nobody here could use it
                break;
            case SANDBOX_CONSUME_EXTENSION: // the token, its size, the handle for a release
                args.getPointer(0x10).setLong(0, 1);
                break;
            case SANDBOX_CONTAINER_EXPECTED: // whether the process should have a container, whether it has it already
                args.getPointer(0).setLong(0, isSandboxed() ? 1 : 0);
                args.getPointer(8).setLong(0, isSandboxed() ? 1 : 0);
                break;
            case AMFI_CHECK_DYLD_POLICY: // what dyld knows of the program, the buffer for what is allowed
                args.getPointer(8).setLong(0, 0); // none of what is for development, such as the environment variables of the log
                break;
            default:
                log.warn("sandbox_ms policyName={}, call={} is unknown: args={}, LR={}", policyName, call, Hex.encodeHexString(args.getByteArray(0, 0x40)), context.getLRPointer());
        }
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

    // what a kernel newer than that of iOS 7 can do for libsystem_pthread
    private static final int PTHREAD_FEATURE_DISPATCHFUNC = 0x01; /* same as WQOPS_QUEUE_NEWSPISUPP, checks for dispatch function support */
    private static final int PTHREAD_FEATURE_FINEPRIO = 0x02; /* are fine grained prioirities available */
    private static final int PTHREAD_FEATURE_BSDTHREADCTL = 0x04; /* is the bsdthread_ctl syscall available */
    private static final int PTHREAD_FEATURE_SETSELF = 0x08; /* is the BSDTHREAD_CTL_SET_SELF command of bsdthread_ctl available */
    private static final int PTHREAD_FEATURE_QOS_MAINTENANCE = 0x10; /* is QOS_CLASS_MAINTENANCE available */
    private static final int PTHREAD_FEATURE_KEVENT_9 = 0x20; /* that of iOS 9 */
    private static final int PTHREAD_FEATURE_KEVENT = 0x40; /* supports direct kevent delivery */
    private static final int PTHREAD_FEATURE_WORKLOOP = 0x80; /* supports workloops */
    private static final int PTHREAD_FEATURE_COOPERATIVE_WORKQ = 0x100; /* supports a cooperative workqueue pool */
    private static final int PTHREAD_FEATURE_QOS_DEFAULT = 0x40000000; /* the kernel supports QOS_CLASS_DEFAULT */
    private static final int PTHREAD_FEATURES = PTHREAD_FEATURE_DISPATCHFUNC | PTHREAD_FEATURE_FINEPRIO | PTHREAD_FEATURE_BSDTHREADCTL | PTHREAD_FEATURE_SETSELF |
            PTHREAD_FEATURE_QOS_MAINTENANCE | PTHREAD_FEATURE_QOS_DEFAULT;

    /**
     * @param version of iOS
     */
    private static int getPthreadFeatures(int version) {
        switch (version) {
            case 8:
                return PTHREAD_FEATURES;
            case 9:
                return PTHREAD_FEATURES | PTHREAD_FEATURE_KEVENT_9;
            case 10:
                return PTHREAD_FEATURES | PTHREAD_FEATURE_KEVENT;
            case 11:
            case 12:
            case 13:
            case 14:
                return PTHREAD_FEATURES | PTHREAD_FEATURE_KEVENT | PTHREAD_FEATURE_WORKLOOP;
            default:
                return PTHREAD_FEATURES | PTHREAD_FEATURE_KEVENT | PTHREAD_FEATURE_WORKLOOP | PTHREAD_FEATURE_COOPERATIVE_WORKQ;
        }
    }

    private static final int PRIORITY_USER_INTERACTIVE = 0x20ff; // that of the main thread of an app

    private int bsdthread_register(Emulator<DarwinFileIO> emulator) {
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
        boolean later = dataSize != 0; // that of iOS 7 has no data
        dispatchQueueOffset = offset;
        workqueue = new Workqueue(emulator, this, fdMap, getMessenger(emulator), start_wqthread, later);
        int result = bsdthread_register(thread_start, pthreadSize);
        if (!later) {
            return result;
        }
        registration = new PthreadRegistrationData(data, dataSize);
        if (!registration.isKnown()) {
            throw new UnsupportedOperationException("bsdthread_register data=" + Hex.encodeHexString(data.getByteArray(0, dataSize)));
        }
        dispatchQueueOffset = registration.dispatch_queue_offset;
        registration.main_qos = PRIORITY_USER_INTERACTIVE;
        registration.pack();
        return getPthreadFeatures(getKernelVersion(emulator));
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

    private int sysctl(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int[] number = context.getPointerArg(0).getIntArray(0, context.getIntArg(1));
        Pointer buffer = context.getPointerArg(2);
        Pointer bufferSize = context.getPointerArg(3);
        Pointer set0 = context.getPointerArg(4);
        int set1 = context.getIntArg(5);
        String msg = "sysctl number=" + Arrays.toString(number) + ", buffer=" + buffer + ", bufferSize=" + bufferSize + ", set0=" + set0 + ", set1=" + set1;

        boolean isName = number[0] == CTL_UNSPEC && number[1] == SYSCTL_NAME2OID;
        if (set0 != null && !isName) {
            log.info("{}", msg);
            emulator.getMemory().setErrno(UnixEmulator.EPERM);
            return -1;
        }
        byte[] value;
        if (isName) {
            String name = new String(Objects.requireNonNull(set0).getByteArray(0, set1), StandardCharsets.UTF_8);
            msg += ", name=" + name;
            if ("unidbg.debug".equals(name)) {
                return verbose || LoggerFactory.getLogger("com.github.unidbg.ios.debug").isDebugEnabled() ? 1 : 0;
            }
            int[] found = getSysctlNumber(emulator, name);
            if (found == null && name.startsWith(HW_OPTIONAL_PREFIX)) { // a feature that the CPU does not have
                log.debug("{}", msg);
                return -UnixEmulator.ENOENT;
            }
            value = found == null ? null : Sysctls.ofInts(found);
        } else {
            value = getSysctl(emulator, number);
        }
        return returnSysctl(emulator, msg, number, value, buffer, bufferSize);
    }

    private static final int MAX_SYSCTL_NAME = 1024;

    /**
     * What newer systems have in place of sysctl with a name, for a number that belonged to sem_getvalue before, which failed.
     */
    private int sysctlbyname(Emulator<?> emulator) {
        Arm64RegisterContext context = emulator.getContext();
        long length = context.getXLong(1);
        if (length < 0 || length >= MAX_SYSCTL_NAME) {
            return -UnixEmulator.ENOSYS; // the second argument of sem_getvalue is a pointer
        }
        String name = new String(context.getXPointer(0).getByteArray(0, (int) length), StandardCharsets.UTF_8);
        String msg = "sysctlbyname name=" + name;
        if (context.getXPointer(4) != null) {
            log.info("{}", msg);
            return -UnixEmulator.EPERM;
        }
        int[] number = getSysctlNumber(emulator, name);
        return returnSysctl(emulator, msg, number, number == null ? null : getSysctl(emulator, number), context.getXPointer(2), context.getXPointer(3));
    }

    /**
     * @param value null for a value that there is not
     */
    private int returnSysctl(Emulator<?> emulator, String msg, int[] number, byte[] value, Pointer buffer, Pointer bufferSize) {
        if (value == null) {
            log.info("{}", msg);
            if (log.isDebugEnabled()) {
                createBreaker(emulator).debug("sysctl unhandled");
            }
            return -UnixEmulator.ENOENT;
        }
        log.debug("{}", msg);
        if (buffer == null) {
            if (bufferSize != null) {
                bufferSize.setLong(0, value.length);
            }
            return 0;
        }
        if (bufferSize == null) {
            return -UnixEmulator.ENOMEM;
        }
        long size = bufferSize.getLong(0);
        if (size == 4 && value.length == 8 && isShortened(emulator, number)) {
            value = Arrays.copyOf(value, 4);
        }
        if (size < value.length) { // which iOS 7.1.2 calls a success, with nothing in the buffer
            bufferSize.setLong(0, 0);
            return 0;
        }
        buffer.write(0, value, 0, value.length);
        bufferSize.setLong(0, value.length);
        if (number[0] == CTL_KERN && number[1] == KERN_BOOTTIME) {
            fillKernelBootTime(buffer);
        } else if (number[0] == CTL_KERN && number[1] == KERN_PROC && value.length > 0) {
            fillProcess(emulator, emulator.getThreadDispatcher().getProcesses().find(number[3]), new KInfoProc64(buffer));
        }
        return 0;
    }

    private void fillProcess(Emulator<?> emulator, GuestProcess guest, KInfoProc64 process) {
        process.unpack();
        process.kp_proc.p_flag = P_LP64 | P_EXEC; // not P_TRACED
        process.kp_proc.p_stat = (byte) (guest.isEnded() ? ProcBsdShortInfo.SZOMB : ProcBsdShortInfo.SRUN);
        process.kp_proc.p_pid = guest.getPid();
        process.kp_proc.p_comm = Arrays.copyOf(Arrays.copyOf(getCommandName(emulator).getBytes(StandardCharsets.UTF_8), MAXCOMLEN), MAXCOMLEN + 1);
        process.kp_eproc.e_ppid = getParent(emulator, guest);
        process.kp_eproc.e_pgid = getGroup(guest);
        process.pack();
    }

    private static String getCommandName(Emulator<?> emulator) {
        return FilenameUtils.getName(emulator.getProcessName());
    }

    /** These two, but not the sizes of the caches for example, fit into an int when the caller has no room for more. */
    private boolean isShortened(Emulator<?> emulator, int[] number) {
        Sysctls.Sysctl sysctl = getSysctls(emulator).find(number);
        return sysctl != null && ("hw.memsize".equals(sysctl.name) || "hw.pagesize".equals(sysctl.name));
    }

    /** @return null when there is no such name */
    private int[] getSysctlNumber(Emulator<?> emulator, String name) {
        if (name.startsWith(HW_OPTIONAL_PREFIX)) {
            Integer value = emulator.getBackend().getCpuFeatures().get(name.substring(HW_OPTIONAL_PREFIX.length()));
            if (value != null) {
                return new int[]{CTL_HW, HW_OPTIONAL, value};
            }
        }
        Sysctls.Sysctl sysctl = getSysctls(emulator).find(name);
        return sysctl == null ? null : sysctl.number;
    }

    /** @return null when there is no such number */
    private byte[] getSysctl(Emulator<?> emulator, int[] number) {
        if (number.length == 3 && number[0] == CTL_HW && number[1] == HW_OPTIONAL) {
            return Sysctls.ofInts(number[2]);
        }
        if (number.length == 4 && number[0] == CTL_KERN && number[1] == KERN_PROC && number[2] == KERN_PROC_PID) {
            return new byte[emulator.getThreadDispatcher().getProcesses().find(number[3]) == null ? 0 : UnidbgStructure.calculateSize(KInfoProc64.class)]; // nothing for a process that is not there
        }
        if (number.length == 6 && number[0] == CTL_NET && number[1] == AF_ROUTE && number[4] == NET_RT_IFLIST) {
            try {
                return RouteMessages.getInterfaceList(getNetworkInterfaces());
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
        Sysctls.Sysctl sysctl = getSysctls(emulator).find(number);
        if (sysctl == null) {
            return null;
        }
        switch (sysctl.name) {
            case "kern.ostype":
                return Sysctls.ofText(getKernelOsType());
            case "kern.osrelease":
                return Sysctls.ofText(getKernelOsRelease());
            case "kern.version":
                return Sysctls.ofText(getKernelVersion());
            case "kern.osversion":
                return Sysctls.ofText(getBuildVersion());
            case "kern.osproductversion":
                return Sysctls.ofText(((MachOLoader) emulator.getMemory()).getSystemVersion());
            case "kern.hostname":
                return Sysctls.ofText(getKernelHostName());
            case "kern.usrstack":
                return Sysctls.ofInts((int) emulator.getMemory().getStackBase());
            case "kern.usrstack64":
                return Sysctls.ofLong(emulator.getMemory().getStackBase());
            case "hw.machine":
                return Sysctls.ofText(getHwMachine());
            case "hw.model":
                return Sysctls.ofText(getHwModel());
            case "hw.product": // the names that the other two have for an iPhone, for a Mac it is the other way around
                return isHostSystem(emulator) ? sysctl.getValue() : Sysctls.ofText(getHwMachine());
            case "hw.target":
                return isHostSystem(emulator) ? sysctl.getValue() : Sysctls.ofText(getHwModel());
            case "hw.targettype":
                return isHostSystem(emulator) ? sysctl.getValue() : Sysctls.ofText(getHwModel().substring(0, getHwModel().lastIndexOf("AP"))); // "N53" for "N53AP"
            case "hw.ncpu":
            case "hw.activecpu":
            case "hw.physicalcpu":
            case "hw.physicalcpu_max":
            case "hw.logicalcpu":
            case "hw.logicalcpu_max":
                return Sysctls.ofInts(getHwNcpu());
            case "hw.pagesize":
                return Sysctls.ofLong(emulator.getPageSize());
            case "hw.pagesize_compat":
                return Sysctls.ofInts(emulator.getPageSize());
            default:
                return sysctl.getValue();
        }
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

    /**
     * @param index of the path in the arguments
     */
    private int open_dprotected_np(Emulator<DarwinFileIO> emulator, int dirfd, int index) {
        RegisterContext context = emulator.getContext();
        int flags = context.getIntArg(index + 1);
        int _class = context.getIntArg(index + 2);
        int dpflags = context.getIntArg(index + 3);
        int mode = context.getIntArg(index + 4);
        int fd = withPath(emulator, dirfd, index, path -> openProtected(emulator, path, flags, _class, mode));
        if (log.isDebugEnabled()) {
            log.debug("open_dprotected_np fd={}, flags=0x{}, class={}, dpflags=0x{}, mode=0x{}", fd, Integer.toHexString(flags), _class, Integer.toHexString(dpflags), Integer.toHexString(mode));
        }
        return fd;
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
        if (log.isDebugEnabled()) {
            log.debug("_kernelrpc_mach_vm_protect_trap target={}, address=0x{}, size=0x{}, set_maximum={}, new_protection=0x{}", target, Long.toHexString(address), Long.toHexString(size), set_maximum, Integer.toHexString(new_protection));
        }
        long offset = address % emulator.getPageSize(); // unlike mprotect it takes any range, and does all pages with a part of it
        return emulator.getMemory().mprotect(address - offset, offset + size, new_protection);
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
        if (!anywhere) { // malloc of iOS 11 reserves the place of its nano zone
            return allocateAt(emulator, address, address.getLong(0), size, flags, cur_protection);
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

    /**
     * mach_vm_map.
     *
     * @param request gets the address where the memory is
     * @return a KERN_*
     */
    private int map(Emulator<?> emulator, MachVmMapRequest request) {
        MachOLoader loader = (MachOLoader) emulator.getMemory();
        int prot = request.cur_protection & UnicornConst.UC_PROT_ALL; // without VM_PROT_IS_MASK
        if ((request.flags & MachO.VM_FLAGS_ANYWHERE) == 0) {
            request.address -= request.address % emulator.getPageSize();
            if (!loader.allocateAt(request.address, ARM.alignSize(request.size, emulator.getPageSize()), prot, (request.flags & MachO.VM_FLAGS_OVERWRITE) != 0)) {
                return Mach.KERN_NO_SPACE;
            }
        } else if (request.mask != 0) {
            request.address = loader.allocate(request.size, request.mask);
        } else {
            request.address = loader.mmap((int) request.size, prot).peer;
        }
        if (request.object != 0) {
            emulator.getBackend().mem_write(request.address, ((MemoryEntry) ports.getPort(request.object)).getContent(request.offset, request.size));
        }
        return Mach.KERN_SUCCESS;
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
            return allocateAt(emulator, address, address.getLong(0), size, flags, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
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
    private static final int WQOPS_QUEUE_REQTHREADS2 = 0x30; /* the same for the cooperative pool, since iOS 15 */
    private static final int WQOPS_THREAD_KEVENT_RETURN = 0x40; /* parks the thread after delivering the passed kevent array */
    private static final int WQOPS_SET_EVENT_MANAGER_PRIORITY = 0x80; /* max() in the provided priority in the the priority of the event manager */
    private static final int WQOPS_THREAD_WORKLOOP_RETURN = 0x100; /* parks the thread after delivering the passed kevent array */
    private static final int WQOPS_SHOULD_NARROW = 0x200; /* checks whether we should narrow our concurrency */
    private static final int WQOPS_SETUP_DISPATCH = 0x400; /* where a queue has its number and its label, for who looks at the process from outside */

    /**
     * @return 0 or the negative errno
     */
    private int _workq_kernreturn(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int options = context.getIntArg(0);
        UnidbgPointer item = context.getPointerArg(1);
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
            case WQOPS_SET_EVENT_MANAGER_PRIORITY: // all threads have the same priority
            case WQOPS_SETUP_DISPATCH:
                return 0;
            case WQOPS_SHOULD_NARROW: // no: a thread is made for every request
                return 0;
            case WQOPS_QUEUE_REQTHREADS:
            case WQOPS_QUEUE_REQTHREADS2:
                return workqueue.requestThreads(arg2, arg3, options == WQOPS_QUEUE_REQTHREADS2);
            case WQOPS_THREAD_RETURN:
            case WQOPS_THREAD_KEVENT_RETURN:
            case WQOPS_THREAD_WORKLOOP_RETURN:
                return workqueue.returnThread(emulator.get(Task.TASK_KEY), item, arg2);
            default:
                throw new UnsupportedOperationException("_workq_kernreturn options=0x" + Integer.toHexString(options) + ", item=" + item + ", arg2=" + arg2 + ", arg3=0x" + Integer.toHexString(arg3));
        }
    }

    private static final int KEVENT_FLAG_IMMEDIATE = 0x1; /* immediate timeout */
    private static final int KEVENT_FLAG_ERROR_EVENTS = 0x2; /* output events only include change errors */
    private static final int KEVENT_FLAG_STACK_DATA = 0x8; /* output data allocated as stack (grows down) */
    private static final int KEVENT_FLAG_WORKQ = 0x20; /* interact with the default workq kq */
    private static final int KEVENT_FLAG_WORKLOOP = 0x400; /* interact with the specified workloop kq */
    private static final int KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST = 0x20000; /* kq lookup by id must exist */
    private static final int KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST = 0x40000; /* kq lookup by id must not exist */

    /**
     * @param sizePointer has the size, null for none
     */
    private static MessageArea createMessageArea(Pointer data, Pointer sizePointer, int flags) {
        return new MessageArea(UnidbgPointer.nativeValue(data), sizePointer == null ? 0 : sizePointer.getLong(0), (flags & KEVENT_FLAG_STACK_DATA) != 0);
    }

    /**
     * The call for the events of a kqueue, or for those that libdispatch gets on the threads of the work queue.
     */
    private int kevent_qos(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int kq = context.getIntArg(0);
        Pointer changelist = context.getPointerArg(1);
        int nchanges = context.getIntArg(2);
        Pointer eventlist = context.getPointerArg(3);
        int nevents = context.getIntArg(4);
        Pointer dataOut = context.getPointerArg(5);
        Pointer dataAvailable = context.getPointerArg(6);
        int flags = context.getIntArg(7);
        String msg = "kevent_qos kq=" + kq + ", changelist=" + changelist + ", nchanges=" + nchanges + ", eventlist=" + eventlist + ", nevents=" + nevents + ", dataOut=" + dataOut + ", dataAvailable=" + dataAvailable + ", flags=0x" + Integer.toHexString(flags);
        log.debug("{}", msg);
        if ((flags & ~(KEVENT_FLAG_IMMEDIATE | KEVENT_FLAG_ERROR_EVENTS | KEVENT_FLAG_STACK_DATA | KEVENT_FLAG_WORKQ)) != 0) {
            throw new UnsupportedOperationException(msg);
        }
        boolean errorsOnly = (flags & KEVENT_FLAG_ERROR_EVENTS) != 0;
        if ((flags & KEVENT_FLAG_WORKQ) != 0) {
            if (nevents > 0 && !errorsOnly) {
                return -UnixEmulator.EINVAL; // a thread only gets them as it starts
            }
            return workqueue.getEvents().change(changelist, nchanges, eventlist, nevents);
        }
        if (dataAvailable != null) {
            throw new UnsupportedOperationException(msg);
        }
        return kevent(emulator, kq, changelist, nchanges, eventlist, nevents, KEventFormat.KEVENT_QOS, createMessageArea(dataOut, null, flags), errorsOnly, (flags & KEVENT_FLAG_IMMEDIATE) != 0 ? 0 : -1);
    }

    /**
     * The call for the events of a serial queue of libdispatch.
     */
    private int kevent_id(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        long id = context.getLongArg(0);
        Pointer changelist = context.getPointerArg(1);
        int nchanges = context.getIntArg(2);
        Pointer eventlist = context.getPointerArg(3);
        int nevents = context.getIntArg(4);
        Pointer dataOut = context.getPointerArg(5);
        Pointer dataAvailable = context.getPointerArg(6);
        int flags = context.getIntArg(7);
        String msg = "kevent_id id=0x" + Long.toHexString(id) + ", changelist=" + changelist + ", nchanges=" + nchanges + ", eventlist=" + eventlist + ", nevents=" + nevents + ", dataOut=" + dataOut + ", dataAvailable=" + dataAvailable + ", flags=0x" + Integer.toHexString(flags);
        log.debug("{}", msg);
        final int knownFlags = KEVENT_FLAG_IMMEDIATE | KEVENT_FLAG_ERROR_EVENTS | KEVENT_FLAG_STACK_DATA | KEVENT_FLAG_WORKLOOP | KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST | KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST;
        boolean errorsOnly = (flags & KEVENT_FLAG_ERROR_EVENTS) != 0;
        if ((flags & ~knownFlags) != 0 || (flags & KEVENT_FLAG_WORKLOOP) == 0 || (!errorsOnly && nevents > 0 && (flags & KEVENT_FLAG_IMMEDIATE) == 0)) {
            throw new UnsupportedOperationException(msg);
        }
        Workloop loop = workqueue.getLoop(id);
        if (loop == null) {
            if ((flags & KEVENT_FLAG_DYNAMIC_KQ_MUST_EXIST) != 0) {
                return -UnixEmulator.ENOENT;
            }
            loop = workqueue.createLoop(id);
        } else if ((flags & KEVENT_FLAG_DYNAMIC_KQ_MUST_NOT_EXIST) != 0) {
            return -UnixEmulator.EEXIST;
        }
        try {
            if (nevents > 0 && !errorsOnly && loop.getThread() != getCurrentThreadPort(emulator)) {
                return -UnixEmulator.EXDEV;
            }
            int count = loop.change(changelist, nchanges, eventlist, nevents);
            WorkloopKnote waiting = loop.takeWaiting();
            if (waiting != null) {
                Pointer lastChange = KEventFormat.KEVENT_QOS.getPointer(changelist, nchanges - 1); // the kernel lets no other one wait
                if (!waiting.isFor(lastChange) || nevents == 0 || !errorsOnly || count != 0) {
                    throw new UnsupportedOperationException(msg + ", count=" + count);
                }
                return waitFor(emulator, new PollWaiter(waiting::isWoken, () -> 0, -1, () -> interruptWait(lastChange, eventlist)));
            }
            if (count != 0 || nevents == 0 || errorsOnly) {
                return count;
            }
            MessageArea area = createMessageArea(dataOut, dataAvailable, flags);
            count = loop.getEvents(eventlist, nevents, area);
            if (dataAvailable != null) {
                dataAvailable.setLong(0, area.getSize());
            }
            return count;
        } finally {
            workqueue.releaseLoop(loop);
        }
    }

    /**
     * A signal ended the wait of a thread for its turn, which the guest gets as an event.
     */
    private static int interruptWait(Pointer change, Pointer eventlist) {
        KEventFormat.KEVENT_QOS.copyError(change, eventlist, UnixEmulator.EINTR);
        return 1;
    }

    private static final int BSDTHREAD_CTL_QOS_OVERRIDE_START = 0x40;
    private static final int BSDTHREAD_CTL_QOS_OVERRIDE_END = 0x80;
    private static final int BSDTHREAD_CTL_SET_SELF = 0x100;
    private static final int BSDTHREAD_CTL_QOS_OVERRIDE_RESET = 0x200;
    private static final int BSDTHREAD_CTL_QOS_OVERRIDE_DISPATCH = 0x400;
    private static final int BSDTHREAD_CTL_QOS_MAX_PARALLELISM = 0x800;
    private static final int BSDTHREAD_CTL_WORKQ_ALLOW_KILL = 0x1000; // so that abort() may use pthread_kill()

    private static final int WORKQ_SET_SELF_QOS_FLAG = 0x1;
    private static final int WORKQ_SET_SELF_VOUCHER_FLAG = 0x2;
    private static final int WORKQ_SET_SELF_FIXEDPRIORITY_FLAG = 0x4;
    private static final int WORKQ_SET_SELF_TIMESHARE_FLAG = 0x8;
    private static final int WORKQ_SET_SELF_WQ_KEVENT_UNBIND = 0x10;

    /**
     * Mostly for the priority of a thread, which all threads have the same of here.
     */
    private int bsdthread_ctl(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int command = context.getIntArg(0);
        long arg1 = context.getLongArg(1);
        long arg2 = context.getLongArg(2);
        long arg3 = context.getLongArg(3);
        String msg = "bsdthread_ctl command=0x" + Integer.toHexString(command) + ", arg1=0x" + Long.toHexString(arg1) + ", arg2=0x" + Long.toHexString(arg2) + ", arg3=0x" + Long.toHexString(arg3);
        log.debug("{}", msg);
        switch (command) {
            case BSDTHREAD_CTL_QOS_OVERRIDE_START:
            case BSDTHREAD_CTL_QOS_OVERRIDE_END:
            case BSDTHREAD_CTL_QOS_OVERRIDE_DISPATCH:
                return ports.getPort((int) arg1) instanceof ThreadPort ? 0 : -UnixEmulator.ESRCH;
            case BSDTHREAD_CTL_QOS_OVERRIDE_RESET:
                return emulator.get(Task.TASK_KEY) instanceof WorkqueueThread ? 0 : -UnixEmulator.EPERM;
            case BSDTHREAD_CTL_SET_SELF:
                return setSelf(emulator, (int) arg2, (int) arg3);
            case BSDTHREAD_CTL_QOS_MAX_PARALLELISM:
                return getHwNcpu();
            case BSDTHREAD_CTL_WORKQ_ALLOW_KILL:
                return 0;
            default:
                throw new UnsupportedOperationException(msg);
        }
    }

    private int setSelf(Emulator<?> emulator, int voucher, int flags) {
        if ((flags & ~(WORKQ_SET_SELF_QOS_FLAG | WORKQ_SET_SELF_VOUCHER_FLAG | WORKQ_SET_SELF_FIXEDPRIORITY_FLAG | WORKQ_SET_SELF_TIMESHARE_FLAG | WORKQ_SET_SELF_WQ_KEVENT_UNBIND)) != 0) {
            throw new UnsupportedOperationException("bsdthread_ctl voucher=0x" + Integer.toHexString(voucher) + ", flags=0x" + Integer.toHexString(flags));
        }
        Task task = emulator.get(Task.TASK_KEY);
        boolean worker = task instanceof WorkqueueThread;
        int error = 0;
        if ((flags & WORKQ_SET_SELF_WQ_KEVENT_UNBIND) != 0) {
            error = worker ? workqueue.releaseEvents((WorkqueueThread) task) : -UnixEmulator.EINVAL;
        }
        if (error == 0 && (flags & WORKQ_SET_SELF_VOUCHER_FLAG) != 0 && voucher != 0 && !(ports.getPort(voucher) instanceof VoucherPort)) {
            error = -UnixEmulator.ENOENT;
        }
        if (error == 0 && worker && (flags & (WORKQ_SET_SELF_FIXEDPRIORITY_FLAG | WORKQ_SET_SELF_TIMESHARE_FLAG)) != 0) {
            error = -DarwinSyscall.ENOTSUP;
        }
        return error;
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
        return finish(emulator, getMessenger(emulator).start(msg, option, send_size, rcv_size, rcv_name, timeout, rcv_msg));
    }

    private int mach_msg2_trap(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer data = context.getPointerArg(0);
        long options = context.getLongArg(1);
        long bitsAndSize = context.getLongArg(2);
        long ports = context.getLongArg(3);
        long voucherAndId = context.getLongArg(4);
        int receiveName = (int) (context.getLongArg(5) >> 32); // behind the number of descriptors
        int receiveSize = context.getIntArg(6); // before the priority
        int timeout = context.getIntArg(7);
        if (log.isDebugEnabled()) {
            log.debug("mach_msg2 data={}, options=0x{}, bitsAndSize=0x{}, ports=0x{}, voucherAndId=0x{}, receiveName=0x{}, receiveSize={}, timeout={}, LR={}", data, Long.toHexString(options),
                    Long.toHexString(bitsAndSize), Long.toHexString(ports), Long.toHexString(voucherAndId), Integer.toHexString(receiveName), receiveSize, timeout, context.getLRPointer());
        }
        return finish(emulator, getMessenger(emulator).start(data, options, bitsAndSize, ports, voucherAndId, receiveSize, receiveName, timeout));
    }

    private int finish(Emulator<?> emulator, MessageCall call) {
        if (call.isReady()) {
            int result = call.finish();
            if (result == Mach.MACH_SEND_TIMED_OUT || result == Mach.MACH_RCV_TIMED_OUT) {
                throw new ThreadContextSwitchException().setReturnValue(result); // it may try again and again until another thread has done its part
            }
            return result;
        }
        return waitFor(emulator, new PollWaiter(call::isReady, call::finish, -1, call::interrupt) {
            @Override
            public boolean isEventLoop() {
                return call.isFromSet();
            }
        });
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

                if (args.which == TASK_BOOTSTRAP_PORT || args.which == TASK_DEBUG_CONTROL_PORT) {
                    TaskGetSpecialPortReply reply = new TaskGetSpecialPortReply(request);
                    reply.unpack();

                    header.toReply(true, reply.size());

                    reply.body.msgh_descriptor_count = 1;
                    reply.port.setSendRight(args.which == TASK_BOOTSTRAP_PORT ? getServicePort(BOOTSTRAP_NAME) : 0);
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
                return vm_remap(emulator, request, header);
            case 4815: // vm_region_recurse_64
            {
                VmRegionRecurse64Request args = new VmRegionRecurse64Request(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("vm_region_recurse_64 args={}", args);
                }

                MemoryRegions regions = new MemoryRegions(emulator);
                MemoryMap memoryMap = regions.find(args.getAddress());
                if (memoryMap == null) {
                    return replyResult(request, header, Mach.KERN_INVALID_ADDRESS);
                }

                byte[] info = regions.getSubmapInfo(memoryMap, args.infoCnt);
                VmRegionRecurse64Reply reply = new VmRegionRecurse64Reply(request);
                header.toReply(false, reply.size() + info.length);
                reply.NDR = args.NDR;
                reply.retCode = Mach.KERN_SUCCESS;
                reply.addressLow = (int) memoryMap.base;
                reply.addressHigh = (int) (memoryMap.base >> 32L);
                reply.sizeLow = (int) memoryMap.size;
                reply.sizeHigh = (int) (memoryMap.size >> 32L);
                reply.nestingDepth = 0;
                reply.infoCnt = info.length / 4;
                reply.pack();
                request.write(reply.size(), info, 0, info.length);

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
            case 404: { // vproc_mig_look_up2
                return vproc_mig_look_up2(emulator, request, header);
            }
            case 118: { // asl_server_message
                AslServerMessageRequest args = new AslServerMessageRequest(request);
                args.unpack();
                if (log.isDebugEnabled()) {
                    log.debug("asl_server_message args={}", args);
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

                MemoryRegions regions = new MemoryRegions(emulator);
                MemoryMap memoryRegion = regions.find(args.address);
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
                reply.info.max_protection = regions.getMaxProtection(memoryRegion);
                reply.info.inheritance = regions.getInheritance(memoryRegion);
                reply.info.shared = memoryRegion.shared;
                reply.info.reserved = false;
                reply.info.offset = regions.getOffset(memoryRegion);
                reply.info.behavior = 0;
                reply.info.user_wired_count = 0;
                reply.pack();

                if (log.isDebugEnabled()) {
                    log.debug("vm_region_64 reply={}", reply);
                }

                return MACH_MSG_SUCCESS;
            }
            case 1000: { // clock_get_time
                boolean isCalendar = ports.getPort(header.msgh_remote_port) == servicePorts.get(getClockName(CALENDAR_CLOCK));
                long nanos = isCalendar ? TimeUnit.MICROSECONDS.toNanos(currentTimeMicros()) : System.nanoTime();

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
            case 3616: { // thread_policy, the old call that gives a thread a priority
                ThreadPolicyRequest args = new ThreadPolicyRequest(request);
                args.unpack();
                if (args.isFixingPriority()) {
                    log.debug("thread_policy args={}", args);
                    return replyResult(request, header, Mach.KERN_SUCCESS); // the threads take turns, whatever their priorities are
                }
                break;
            }
            case 4811: { // _kernelrpc_mach_vm_map
                MachVmMapRequest args = new MachVmMapRequest(request);
                args.unpack();
                log.debug("_kernelrpc_mach_vm_map args={}", args);

                MachVmMapReply reply = new MachVmMapReply(request);
                reply.unpack();

                header.toReply(false, reply.size());

                reply.NDR = args.NDR;
                reply.retCode = map(emulator, args);
                reply.address = args.address;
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

                byte[] content = (args.permission & MemoryEntry.NEW_MEMORY) != 0 ? new byte[(int) args.size] : backend.mem_read(args.offset, args.size);
                reply.status = 1;
                reply.object_handle = ports.copyOut(new MemoryEntry(content).makeSend());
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

                Pointer state = request.share(args.size() - 4);
                int result = machTraps.controlPurgable(args.address, args.control, state);
                if (result != Mach.KERN_SUCCESS) {
                    return replyResult(request, header, result);
                }
                int last = state.getInt(0);

                PurgableControlReply reply = new PurgableControlReply(request);
                reply.unpack();

                header.toReply(false, reply.size());

                reply.NDR = args.NDR;
                reply.retCode = Mach.KERN_SUCCESS;
                reply.state = last;
                reply.pack();
                log.debug("vm_purgable_control reply={}, header={}", reply, header);
                return MACH_MSG_SUCCESS;
            }
            case 3410: { // task_set_special_port: int which, and the port
                if (request.getInt(0x18) == TASK_DEBUG_CONTROL_PORT) { // behind the descriptor and the NDR
                    return replyResult(request, header, Mach.KERN_SUCCESS); // the right in the message stays with the kernel
                }
                break;
            }
            case 412: { // host_get_special_port: int node, int which
                if (!credentials.isRoot()) { // the port that only root gets for the host is needed
                    return replyResult(request, header, Mach.KERN_INVALID_ARGUMENT);
                }
                final int HOST_PORT = 1;
                if (request.getInt(12) == HOST_PORT) { // behind the NDR and the node
                    TaskGetSpecialPortReply reply = new TaskGetSpecialPortReply(request);
                    reply.unpack();
                    header.toReply(true, reply.size());
                    reply.body.msgh_descriptor_count = 1;
                    reply.port.setSendRight(getServicePort("host"));
                    reply.pack();
                    return MACH_MSG_SUCCESS;
                }
                break;
            }
            case 217: { // host_request_notification of a change of the calendar, which there is none of here
                return replyResult(request, header, Mach.KERN_SUCCESS);
            }
            default:
                break;
        }

        log.warn("mach_msg_trap message={}, body={}, lr={}", machMessage, Hex.encodeHexString(machMessage.getBody()), UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_LR));
        if (log.isDebugEnabled() || LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
            createBreaker(emulator).debug("Unhandled mach_msg_trap id=" + header.msgh_id);
        }
        return -1;
    }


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
        return kevent(emulator, kq, changelist, nchanges, eventlist, nevents, extended ? KEventFormat.KEVENT64 : KEventFormat.KEVENT, TimeSpec.createTimeSpec(emulator, timeout));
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
        return getSignals(emulator).changeAlternateStack(getCurrentThread(emulator), nstack, ostack);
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
        Pointer ticks = getKernelVersion(emulator) < 10 ? null : context.getPointerArg(2); // before that it had two arguments
        if (ticks != null) {
            ticks.setLong(0, MachTime.now());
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
                return SYSTEM_CLOCK_NAME;
            case CALENDAR_CLOCK:
                return "calendar clock";
            default:
                throw new UnsupportedOperationException("clock_id=" + clock_id);
        }
    }

    private int close_NOCANCEL(Emulator<?> emulator) {
        Backend backend = emulator.getBackend();
        int fd = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).intValue();
        if (log.isDebugEnabled()) {
            log.debug("close_NOCANCEL fd={}", fd);
        }

        return close(emulator, fd);
    }

    private int read_NOCANCEL(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        Pointer buffer = context.getPointerArg(1);
        int count = context.getIntArg(2);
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
        return waitToWrite(emulator, createWriteWaiter(emulator, socket, data, flags, rest -> {
            int written = socket.sendMessage(rest, message[0], flags | SocketIO.MSG_DONTWAIT, name, namelen);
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

    private int connect(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer addr = context.getPointerArg(1);
        int addrlen = context.getIntArg(2);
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

    private long mmap(Emulator<?> emulator) {
        Arm64RegisterContext context = emulator.getContext();
        UnidbgPointer addr = context.getXPointer(0);
        long length = context.getXLong(1);
        int prot = context.getXInt(2);
        int flags = context.getXInt(3);
        int fd = context.getXInt(4);
        long offset = context.getXLong(5);

        int tag = 0;
        if ((flags & MachO.MAP_ANONYMOUS) != 0) {
            if (fd != -1 && (fd & ~MachO.VM_FLAGS_OF_MMAP) != 0) {
                return -UnixEmulator.EINVAL;
            }
            tag = fd >>> 24;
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

    private int necp_match_policy(Emulator<?> emulator, int version) {
        RegisterContext context = emulator.getContext();
        Pointer parameters = context.getPointerArg(0), result = context.getPointerArg(2);
        long size = context.getLongArg(1);
        if (parameters == null || size <= 0 || size > NetworkPolicyFile.MAX_MATCH_SIZE || result == null) {
            return -UnixEmulator.EINVAL;
        }
        try {
            byte[] match = new NetworkPolicyFile(getNetworkInterfaces(), getDynamicStore()).match(parameters.getByteArray(0, (int) size), version);
            result.write(0, match, 0, match.length);
            return 0;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static final int THREAD_COUNTS_CPI = 1;
    private static final int WORK_INTERVAL_OPERATION_CREATE2 = 4;

    private int necp_open(Emulator<?> emulator) {
        int flags = emulator.getContext().getIntArg(0);
        log.debug("necp_open flags=0x{}", Integer.toHexString(flags));
        if ((flags & ~NetworkPolicyFile.NECP_OPEN_FLAG_BACKGROUND) != 0) {
            return -UnixEmulator.EACCES; // an app may not watch others
        }
        try {
            int fd = addFileIO(new NetworkPolicyFile(getNetworkInterfaces(), getDynamicStore()));
            setCloseOnExec(fd, true);
            return fd;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private int necp_client_action(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        DarwinFileIO file = fdMap.get(context.getIntArg(0));
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        if (!(file instanceof NetworkPolicyFile)) {
            return -UnixEmulator.EINVAL;
        }
        return ((NetworkPolicyFile) file).doAction(context.getIntArg(1), context.getPointerArg(2), context.getIntArg(3), context.getPointerArg(4), context.getIntArg(5));
    }

    private int socket(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int domain = context.getIntArg(0);
        int type = context.getIntArg(1) & 0x7ffff;
        int protocol = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("socket domain={}, type={}, protocol={}", domain, type, protocol);
        }

        if (domain == SocketIO.AF_LOCAL) {
            return localSocket(emulator, type, protocol);
        }
        if (domain == SocketIO.AF_SYSTEM && type == SocketIO.SOCK_DGRAM && protocol == ControlSocket.SYSPROTO_CONTROL) {
            return addFileIO(new ControlSocket());
        }
        if (domain == SocketIO.AF_ROUTE && type == SocketIO.SOCK_RAW) {
            return addFileIO(new RouteSocket(this));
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
        throw new UnsupportedOperationException("socket domain=" + domain + ", type=" + type + ", protocol=" + protocol + ", LR=" + context.getLRPointer());
    }

    private int write(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return write(emulator, context.getIntArg(0), context.getPointerArg(1), context.getIntArg(2));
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
        if ((prot & UnicornConst.UC_PROT_WRITE) != 0 && getSharedMappings().isReadOnly(alignedAddress, alignedAddress + alignedLength)) {
            return -UnixEmulator.EACCES;
        }
        return emulator.getMemory().mprotect(alignedAddress, alignedLength, prot);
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
