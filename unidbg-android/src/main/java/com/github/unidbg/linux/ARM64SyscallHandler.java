package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.LongJumpException;
import com.github.unidbg.StopEmulatorException;
import com.github.unidbg.Svc;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.context.Arm64RegisterContext;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.struct.RLimit64;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.thread.PopContextException;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadContextSwitchException;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.struct.TimeSpec;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.UnicornConst;

/**
 * <a href="http://androidxref.com/6.0.0_r5/xref/external/kernel-headers/original/uapi/asm-generic/unistd.h">unistd</a>
 */
public class ARM64SyscallHandler extends AndroidSyscallHandler {

    private static final Logger log = LoggerFactory.getLogger(ARM64SyscallHandler.class);

    private final SvcMemory svcMemory;

    public ARM64SyscallHandler(SvcMemory svcMemory) {
        super();

        this.svcMemory = svcMemory;
    }

    /**
     * An MRS of an ID register is undefined for user code, and the kernel answers it, since 4.11: of CRm 0 it knows these
     * three registers only, and of 2 to 7 all.
     *
     * @return <code>false</code> for another instruction
     */
    private boolean emulateIdRegister(Backend backend, UnidbgPointer pc) {
        int insn = pc.getInt(0);
        int crm = (insn >> 8) & 0xf;
        int op2 = (insn >> 5) & 7;
        if ((insn & 0xfffff000) != 0xd5380000 || !(crm == 0 ? op2 == 0 || op2 == 5 || op2 == 6 : crm >= 2 && crm <= 7)) {
            return false;
        }
        long value = readIdRegister(backend, crm, op2);
        int rt = insn & 0x1f;
        if (log.isDebugEnabled()) {
            log.debug("MRS of S3_0_C0_C{}_{} at {}: 0x{}", crm, op2, pc, Long.toHexString(value));
        }
        if (rt < 29) {
            backend.reg_write(Arm64Const.UC_ARM64_REG_X0 + rt, value);
        } else if (rt < 31) {
            backend.reg_write(Arm64Const.UC_ARM64_REG_X29 + rt - 29, value);
        }
        backend.reg_write(Arm64Const.UC_ARM64_REG_PC, pc.peer + 4);
        return true;
    }

    /**
     * What the kernel tells user code of the ID register S3_0_C0_C&lt;crm&gt;_&lt;op2&gt;, here of a Cortex-A53. It gives
     * the fields that matter to user code only, the others as if the CPU had nothing. Override it for another device,
     * together with {@link #getHwcap(Backend)}, which tells of the same features.
     */
    protected long readIdRegister(Backend backend, int crm, int op2) {
        switch (crm << 4 | op2) {
            case 0x00: // MIDR_EL1: r0p4
                return 0x410fd034;
            case 0x05: // MPIDR_EL1
                return 0x80000000L;
            case 0x40: // ID_AA64PFR0_EL1: FP, Advanced SIMD, 64-bit code
                return 0x11;
            case 0x50: // ID_AA64DFR0_EL1
                return 6;
            case 0x60: // ID_AA64ISAR0_EL1: AES, PMULL, SHA1, SHA256, CRC32
                return backend.hasCryptoInstructions() ? 0x11120 : 0x10000;
            case 0x70: // ID_AA64MMFR0_EL1
                return 0xff000000L;
            default:
                return 0;
        }
    }

    private static final int HWCAP_FP = 1;
    private static final int HWCAP_ASIMD = 1 << 1;
    private static final int HWCAP_EVTSTRM = 1 << 2;
    private static final int HWCAP_AES = 1 << 3;
    private static final int HWCAP_PMULL = 1 << 4;
    private static final int HWCAP_SHA1 = 1 << 5;
    private static final int HWCAP_SHA2 = 1 << 6;
    private static final int HWCAP_CRC32 = 1 << 7;
    private static final int HWCAP_CPUID = 1 << 11; // the kernel answers reads of the ID registers

    /**
     * Those of the CPU that {@link #readIdRegister} describes.
     */
    @Override
    protected long getHwcap(Backend backend) {
        int hwcap = HWCAP_FP | HWCAP_ASIMD | HWCAP_EVTSTRM | HWCAP_CRC32 | HWCAP_CPUID;
        return backend.hasCryptoInstructions() ? hwcap | HWCAP_AES | HWCAP_PMULL | HWCAP_SHA1 | HWCAP_SHA2 : hwcap;
    }

    @Override
    protected void handleInterrupt(Emulator<AndroidFileIO> emulator, Backend backend, int intno, int swi) {
        UnidbgPointer pc = UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_PC);

        if (intno == ARMEmulator.EXCP_BKPT) { // brk
            int instruction = pc.getInt(0);
            handleBreakpoint(emulator, backend, pc, instruction >> 5 & 0xffff, Arm64Svc.isBrk(instruction));
            return;
        }
        if (intno == ARMEmulator.EXCP_UDEF && emulateIdRegister(backend, pc)) {
            return;
        }
        checkSyscall(emulator, backend, intno, pc);
        ((AndroidElfLoader) emulator.getMemory()).takeSyscallErrno(); // of the time before this call

        int NR = backend.reg_read(Arm64Const.UC_ARM64_REG_X8).intValue();
        String syscall = null;
        Throwable exception = null;
        try {
            if (swi == 0 && NR == 0 && backend.reg_read(Arm64Const.UC_ARM64_REG_X16).intValue() == Svc.POST_CALLBACK_SYSCALL_NUMBER) { // postCallback
                int number = backend.reg_read(Arm64Const.UC_ARM64_REG_X12).intValue();
                Svc svc = svcMemory.getSvc(number);
                if (svc != null) {
                    svc.handlePostCallback(emulator);
                    return;
                }
                backend.emu_stop();
                throw new IllegalStateException("svc number: " + swi);
            }
            if (swi == 0 && NR == 0 && backend.reg_read(Arm64Const.UC_ARM64_REG_X16).intValue() == Svc.PRE_CALLBACK_SYSCALL_NUMBER) { // preCallback
                int number = backend.reg_read(Arm64Const.UC_ARM64_REG_X12).intValue();
                Svc svc = svcMemory.getSvc(number);
                if (svc != null) {
                    svc.handlePreCallback(emulator);
                    return;
                }
                backend.emu_stop();
                throw new IllegalStateException("svc number: " + swi);
            }
            if (swi != 0) {
                if (swi == Arm64Svc.SVC_MAX) {
                    throw new PopContextException();
                }
                if (swi == Arm64Svc.SVC_MAX - 1) {
                    throw new ThreadContextSwitchException();
                }
                Svc svc = svcMemory.getSvc(swi);
                if (svc != null) {
                    log.debug("swi={}, svc={}", swi, svc);
                    syscall = svc.getName();
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, svc.handle(emulator));
                    return;
                }
                backend.emu_stop();
                throw new BackendException("svc number: " + swi);
            }

            if (log.isTraceEnabled()) {
                ARM.showRegs64(emulator, null);
            }

            if (handleSyscall(emulator, NR)) {
                return;
            }

            switch (NR) {
                case 17:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getcwd(emulator));
                    return;
                case 19:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, eventfd2(emulator));
                    return;
                case 20:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, epoll_create1(emulator, emulator.getContext().getIntArg(0)));
                    return;
                case 21:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, epoll_ctl(emulator));
                    return;
                case 22:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, epoll_wait(emulator, emulator.getContext().getPointerArg(4)));
                    return;
                case 74:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, signalfd4(emulator));
                    return;
                case 85:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, timerfd_create(emulator));
                    return;
                case 86:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, timerfd_settime(emulator));
                    return;
                case 87:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, timerfd_gettime(emulator));
                    return;
                case 95:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, waitid(emulator, emulator.getContext().getPointerArg(4)));
                    return;
                case 243:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, recvmmsg(emulator, emulator.getContext().getPointerArg(4)));
                    return;
                case 269:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sendmmsg(emulator));
                    return;
                case 64:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, write(emulator));
                    return;
                case 221:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, execve(emulator));
                    return;
                case 62:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, lseek(emulator));
                    return;
                case 172: // getpid
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, emulator.getPid());
                    return;
                case 178: // gettid
                    Task task = emulator.get(Task.TASK_KEY);
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, task == null ? 0 : task.getId());
                    return;
                case 129:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, kill(emulator));
                    return;
                case 29:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, ioctl(emulator));
                    return;
                case 34:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, mkdirat(emulator));
                    return;
                case 35:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, unlinkat(emulator));
                    return;
                case 36:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, symlinkat(emulator));
                    return;
                case 37:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, linkat(emulator));
                    return;
                case 38:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, renameat(emulator));
                    return;
                case 276:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, renameat2(emulator, emulator.getContext().getIntArg(4)));
                    return;
                case 47:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, fallocate(emulator));
                    return;
                case 49:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, chdir(emulator));
                    return;
                case 50:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, fchdir(emulator));
                    return;
                case 53:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, fchmodat(emulator));
                    return;
                case 54:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, fchownat(emulator));
                    return;
                case 55:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, fchown(emulator));
                    return;
                case 56:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, openat(emulator));
                    return;
                case 57:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, close(emulator));
                    return;
                case 59:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, pipe2(emulator));
                    return;
                case 63:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, read(backend, emulator));
                    return;
                case 23:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, dup(emulator));
                    return;
                case 24:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, dup3(emulator));
                    return;
                case 43: {
                    RegisterContext context = emulator.getContext();
                    Pointer pathPointer = context.getPointerArg(0);
                    Pointer buf = context.getPointerArg(1);
                    String path = pathPointer.getString(0);
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, statfs64(emulator, path, buf));
                    return;
                }
                case 44: {
                    RegisterContext context = emulator.getContext();
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, fstatfs64(emulator, context.getIntArg(0), context.getPointerArg(1)));
                    return;
                }
                case 45:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, truncate(emulator));
                    return;
                case 46:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, ftruncate(emulator));
                    return;
                case 133:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, rt_sigsuspend(emulator));
                    return;
                case 134:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sigaction(emulator));
                    return;
                case 72:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, pselect6(emulator));
                    return;
                case 78:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, readlinkat(emulator));
                    return;
                case 80:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, fstat(emulator));
                    return;
                case 82:
                case 83: // fdatasync
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, fsync(emulator));
                    return;
                case 96:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, set_tid_address(emulator));
                    return;
                case 98:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, futex(emulator));
                    return;
                case 220: {
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, clone(emulator));
                    return;
                }
                case 160:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, uname(emulator));
                    return;
                case 132:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sigaltstack(emulator));
                    return;
                case 135:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sigprocmask(emulator));
                    return;
                case 32:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, flock(emulator));
                    return;
                case 66:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, writev(emulator));
                    return;
                case 65:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, readv(emulator));
                    return;
                case 67:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, pread64(emulator));
                    return;
                case 68:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, pwrite64(emulator));
                    return;
                case 81: // sync
                    return;
                case 52:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, fchmod(emulator));
                    return;
                case 88:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, utimensat(emulator));
                    return;
                case 92:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, personality(emulator));
                    return;
                case 144:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, setgid(emulator));
                    return;
                case 147:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, setresuid(emulator));
                    return;
                case 149:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, setresgid(emulator));
                    return;
                case 154:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, setpgid(emulator));
                    return;
                case 156:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getsid(emulator));
                    return;
                case 158:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getgroups(emulator));
                    return;
                case 166:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, umask(emulator));
                    return;
                case 179:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sysinfo(emulator));
                    return;
                case 168:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getcpu(emulator));
                    return;
                case 101:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, nanosleep(emulator));
                    return;
                case 102:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getitimer(emulator));
                    return;
                case 103:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, setitimer(emulator));
                    return;
                case 107:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, timer_create(emulator));
                    return;
                case 108:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, timer_gettime(emulator));
                    return;
                case 109:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, timer_getoverrun(emulator));
                    return;
                case 110:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, timer_settime(emulator));
                    return;
                case 111:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, timer_delete(emulator));
                    return;
                case 115:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, clock_nanosleep(emulator));
                    return;
                case 119:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sched_setscheduler(emulator));
                    return;
                case 122:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sched_setaffinity(emulator));
                    return;
                case 123:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sched_getaffinity(emulator));
                    return;
                case 124:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sched_yield(emulator));
                    return;
                case 136:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, rt_sigpending(emulator));
                    return;
                case 137:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, rt_sigtimedwait(emulator));
                    return;
                case 138:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, rt_sigqueue(emulator));
                    return;
                case 140:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, setpriority(emulator));
                    return;
                case 167:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, prctl(emulator));
                    return;
                case 169:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, gettimeofday(emulator));
                    return;
                case 73:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, ppoll(emulator));
                    return;
                case 173:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getppid(emulator));
                    return;
                case 174: // getuid
                case 175: // geteuid
                case 176: // getgid
                case 177: // getegid
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, 0);
                    return;
                case 200:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, bind(emulator));
                    return;
                case 201:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, listen(emulator));
                    return;
                case 214:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, brk(backend, emulator));
                    return;
                case 215:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, munmap(backend, emulator));
                    return;
                case 216:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, mremap(emulator));
                    return;
                case 61:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getdents64(emulator));
                    return;
                case 233:
                    syscall = "madvise";
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, madvise(emulator));
                    return;
                case 25:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, fcntl(emulator));
                    return;
                case 222:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, mmap(backend, emulator));
                    return;
                case 226:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, mprotect(emulator));
                    return;
                case 227:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, msync(emulator));
                    return;
                case 93:
                    exit(emulator);
                    return;
                case 94:
                    exit_group(emulator);
                    return;
                case 113:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, clock_gettime(emulator));
                    return;
                case 117:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, ptrace(emulator));
                    return;
                case 120:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sched_getscheduler(emulator));
                    return;
                case 121:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sched_getparam(emulator));
                    return;
                case 131:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, tgkill(emulator));
                    return;
                case 141:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getpriority(emulator));
                    return;
                case 163:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getrlimit64(emulator));
                    return;
                case 198:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, socket(emulator));
                    return;
                case 199:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, socketpair(emulator));
                    return;
                case 203:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, connect(emulator));
                    return;
                case 204:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getsockname(emulator));
                    return;
                case 242:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, accept4(emulator));
                    return;
                case 205:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getpeername(emulator));
                    return;
                case 206:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sendto(emulator));
                    return;
                case 207:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, recvfrom(emulator));
                    return;
                case 211:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, sendmsg(emulator));
                    return;
                case 212:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, recvmsg(emulator));
                    return;
                case 208:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, setsockopt(emulator));
                    return;
                case 209:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getsockopt(emulator));
                    return;
                case 210:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, shutdown(emulator));
                    return;
                case 228:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, mlock(emulator));
                    return;
                case 260:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, wait4(emulator));
                    return;
                case 278:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, getrandom(emulator));
                    return;
                case 79:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, fstatat64(emulator));
                    return;
                case 48:
                    backend.reg_write(Arm64Const.UC_ARM64_REG_X0, faccessat(emulator));
                    return;
            }
        } catch (StopEmulatorException | LongJumpException e) {
            backend.emu_stop();
            throw e;
        } catch (Throwable e) {
            backend.emu_stop();
            exception = e;
        } finally {
            if (swi == 0 && NR != 0) { // not the function that a callback follows
                returnErrno(emulator);
            }
        }

        if (exception == null && handleUnknownSyscall(emulator, NR)) {
            returnErrno(emulator);
            return;
        }

        log.warn("handleInterrupt intno={}, NR={}, svcNumber=0x{}, PC={}, LR={}, syscall={}", intno, NR, Integer.toHexString(swi), pc, UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_LR), syscall, exception);
        if (log.isDebugEnabled()) {
            emulator.attach().debug("Unhandled syscall NR=" + NR + " (" + syscall + ") at " + pc);
        }
        if (exception instanceof RuntimeException) {
            throw (RuntimeException) exception;
        }
    }

    private static final int RLIMIT_STACK = 3; /* max stack size */

    private long getrlimit64(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int resource = context.getIntArg(0);
        Pointer ptr = context.getPointerArg(1);
        if (resource == RLIMIT_STACK) {
            RLimit64 rlimit64 = new RLimit64(ptr);
            long size = (long) Memory.STACK_SIZE_OF_PAGE * emulator.getPageSize();
            rlimit64.rlim_cur = size;
            rlimit64.rlim_max = size;
            rlimit64.pack();
            return 0;
        } else {
            throw new UnsupportedOperationException("getrlimit64 resource=" + resource + ", rlimit64=" + ptr);
        }
    }

    private int clone(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return clone(emulator, () -> (int) fork(emulator), context.getPointerArg(4), context.getPointerArg(5), context.getPointerArg(6));
    }

    protected long fork(Emulator<?> emulator) {
        if (hasProgramRunner()) {
            return forkProgram(emulator);
        }
        log.info("fork");
        emulator.getMemory().setErrno(UnixEmulator.ENOSYS);
        return -1;
    }

    private int flock(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        int operation = context.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("flock fd={}, operation={}", fd, operation);
        }
        return 0;
    }

    private int pselect6(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return select(emulator, "pselect6", context.getIntArg(0), context.getPointerArg(1), context.getPointerArg(2), context.getPointerArg(3), toMillis(TimeSpec.createTimeSpec(emulator, context.getPointerArg(4))), getSelectMask(context.getPointerArg(5)));
    }

    private int recvfrom(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return recvfrom(emulator, context.getIntArg(0), context.getPointerArg(1), context.getIntArg(2), context.getIntArg(3), context.getPointerArg(4), context.getPointerArg(5));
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

    private int connect(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer addr = context.getPointerArg(1);
        int addrlen = context.getIntArg(2);
        return connect(emulator, sockfd, addr, addrlen);
    }

    private int getsockopt(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return getsockopt(context.getIntArg(0), context.getIntArg(1), context.getIntArg(2), context.getPointerArg(3), context.getPointerArg(4));
    }

    private int setsockopt(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return setsockopt(context.getIntArg(0), context.getIntArg(1), context.getIntArg(2), context.getPointerArg(3), context.getIntArg(4));
    }

    private int getppid(Emulator<AndroidFileIO> emulator) {
        if (log.isDebugEnabled()) {
            log.debug("getppid");
        }
        return emulator.getPid();
    }

    private int munmap(Backend backend, Emulator<?> emulator) {
        long timeInMillis = System.currentTimeMillis();
        long start = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
        long length = backend.reg_read(Arm64Const.UC_ARM64_REG_X1).longValue();
        emulator.getMemory().munmap(start, length);
        if (log.isDebugEnabled()) {
            log.debug("munmap start=0x{}, length={}, offset={}", Long.toHexString(start), length, System.currentTimeMillis() - timeInMillis);
        }
        return 0;
    }

    private long mremap(Emulator<?> emulator) {
        Arm64RegisterContext context = emulator.getContext();
        UnidbgPointer old_address = context.getXPointer(0);
        int old_size = context.getXInt(1);
        int new_size = context.getXInt(2);
        int flags = context.getXInt(3);
        UnidbgPointer new_address = context.getXPointer(4);
        return mremap(emulator, old_address, old_size, new_size, flags, new_address);
    }

    private int prctl(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return prctl(emulator, context.getIntArg(0), context.getLongArg(1), context.getPointerArg(2), context.getIntArg(3), context.getPointerArg(4));
    }

    protected long ptrace(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int request = context.getIntArg(0);
        int pid = context.getIntArg(1);
        Pointer addr = context.getPointerArg(2);
        Pointer data = context.getPointerArg(3);
        log.info("ptrace request=0x{}, pid={}, addr={}, data={}", Integer.toHexString(request), pid, addr, data);
        return 0;
    }

    private int fcntl(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        int cmd = context.getIntArg(1);
        long arg = context.getLongArg(2);
        return fcntl(emulator, fd, cmd, arg);
    }

    private long brk(Backend backend, Emulator<?> emulator) {
        long address = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
        if (log.isDebugEnabled()) {
            log.debug("brk address=0x{}", Long.toHexString(address));
        }
        return emulator.getMemory().brk(address);
    }

    private int mprotect(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return mprotect(emulator, context.getLongArg(0), context.getLongArg(1), context.getIntArg(2));
    }

    private long mmap(Backend backend, Emulator<?> emulator) {
        long start = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).longValue();
        long length = backend.reg_read(Arm64Const.UC_ARM64_REG_X1).longValue();
        int prot = backend.reg_read(Arm64Const.UC_ARM64_REG_X2).intValue();
        int flags = backend.reg_read(Arm64Const.UC_ARM64_REG_X3).intValue();
        int fd = backend.reg_read(Arm64Const.UC_ARM64_REG_X4).intValue();
        long offset = backend.reg_read(Arm64Const.UC_ARM64_REG_X5).longValue();
        if (offset < 0) {
            return -UnixEmulator.EOVERFLOW;
        }
        if (offset % emulator.getPageSize() != 0) {
            throw new IllegalArgumentException("offset=0x" + Long.toHexString(offset));
        }

        boolean warning = length > 0x10000000 && prot != UnicornConst.UC_PROT_NONE; // which only reserves the addresses
        if (log.isDebugEnabled() || warning) {
            String msg = "mmap start=0x" + Long.toHexString(start) + ", length=" + length + ", prot=0x" + Integer.toHexString(prot) + ", flags=0x" + Integer.toHexString(flags) + ", fd=" + fd + ", offset=" + offset;
            if (warning) {
                log.warn(msg);
                if (log.isTraceEnabled()) {
                    emulator.attach().debug("mmap warning");
                }
            } else {
                log.debug(msg);
            }
        }
        long mapped = emulator.getMemory().mmap2(start, length, prot, flags, fd, offset);
        if (log.isDebugEnabled()) {
            log.debug("mmap start=0x{}, mapped=0x{}, length=0x{}, prot=0x{}, flags=0x{}, fd={}, offset={}, task={}", Long.toHexString(start), Long.toHexString(mapped), Long.toHexString(length), Integer.toHexString(prot), Integer.toHexString(flags), fd, offset, emulator.getThreadDispatcher().getRunningTask());
        }
        return mapped;
    }

    private int fallocate(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return fallocate(context.getIntArg(0), context.getIntArg(1), context.getLongArg(2), context.getLongArg(3));
    }

    private int ioctl(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return ioctl(emulator, context.getIntArg(0), context.getLongArg(1), context.getLongArg(2));
    }

    private int write(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        Pointer buffer = context.getPointerArg(1);
        int count = context.getIntArg(2);
        return write(emulator, fd, buffer, count);
    }

    private int pread64(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return pread(emulator, context.getIntArg(0), context.getPointerArg(1), context.getIntArg(2), context.getLongArg(3));
    }

    private int pwrite64(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return pwrite(emulator, context.getIntArg(0), context.getPointerArg(1), context.getIntArg(2), context.getLongArg(3));
    }

    private int read(Backend backend, Emulator<?> emulator) {
        int fd = backend.reg_read(Arm64Const.UC_ARM64_REG_X0).intValue();
        Pointer buffer = UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_X1);
        int count = backend.reg_read(Arm64Const.UC_ARM64_REG_X2).intValue();
        return read(emulator, fd, buffer, count);
    }
}
