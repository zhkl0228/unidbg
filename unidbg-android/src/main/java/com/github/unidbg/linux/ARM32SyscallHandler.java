package com.github.unidbg.linux;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.LongJumpException;
import com.github.unidbg.StopEmulatorException;
import com.github.unidbg.Svc;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.ArmSvc;
import com.github.unidbg.arm.ThumbSvc;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.context.Arm32RegisterContext;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.thread.PopContextException;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadContextSwitchException;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.struct.TimeSpec;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.ArmConst;
import unicorn.UnicornConst;

import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.util.function.ToIntFunction;

/**
 * <a href="http://androidxref.com/6.0.0_r5/xref/bionic/libc/kernel/uapi/asm-arm/asm/unistd.h">unistd</a>
 */
public class ARM32SyscallHandler extends AndroidSyscallHandler {

    private static final Logger log = LoggerFactory.getLogger(ARM32SyscallHandler.class);

    private final SvcMemory svcMemory;

    public ARM32SyscallHandler(SvcMemory svcMemory) {
        super();

        this.svcMemory = svcMemory;
    }

    private static final int HWCAP_HALF = 1 << 1;
    private static final int HWCAP_THUMB = 1 << 2;
    private static final int HWCAP_FAST_MULT = 1 << 4;
    private static final int HWCAP_VFP = 1 << 6;
    private static final int HWCAP_EDSP = 1 << 7;
    private static final int HWCAP_NEON = 1 << 12;
    private static final int HWCAP_VFPv3 = 1 << 13;
    private static final int HWCAP_TLS = 1 << 15;
    private static final int HWCAP_VFPv4 = 1 << 16;
    private static final int HWCAP_IDIVA = 1 << 17;
    private static final int HWCAP_IDIVT = 1 << 18;
    private static final int HWCAP_VFPD32 = 1 << 19;
    private static final int HWCAP_LPAE = 1 << 20;
    private static final int HWCAP_EVTSTRM = 1 << 21;

    /**
     * Those of a Cortex-A15, the CPU that unicorn2 emulates: ARMv7, without instructions for AES, SHA1, SHA256 and CRC32.
     */
    @Override
    protected long getHwcap(Backend backend) {
        return HWCAP_HALF | HWCAP_THUMB | HWCAP_FAST_MULT | HWCAP_VFP | HWCAP_EDSP | HWCAP_NEON | HWCAP_VFPv3 | HWCAP_TLS |
                HWCAP_VFPv4 | HWCAP_IDIVA | HWCAP_IDIVT | HWCAP_VFPD32 | HWCAP_LPAE | HWCAP_EVTSTRM;
    }

    @Override
    protected void handleInterrupt(Emulator<AndroidFileIO> emulator, Backend backend, int intno, int swi) {
        UnidbgPointer pc = UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_PC);
        if (intno == ARMEmulator.EXCP_BKPT) { // bkpt
            if (ARM.isThumb(backend)) {
                int instruction = pc.getShort(0) & 0xffff;
                handleBreakpoint(emulator, backend, pc, instruction & 0xff, instruction >> 8 == 0xbe);
            } else {
                int instruction = pc.getInt(0);
                handleBreakpoint(emulator, backend, pc, (instruction & 0xf) | ((instruction >> 8) & 0xfff) << 4, (instruction & 0x0ff000f0) == 0x01200070);
            }
            return;
        }
        checkSyscall(emulator, backend, intno, pc);
        ((AndroidElfLoader) emulator.getMemory()).takeSyscallErrno(); // of the time before this call

        int NR = backend.reg_read(ArmConst.UC_ARM_REG_R7).intValue();
        String syscall = null;
        Throwable exception = null;
        try {
            if (swi == 0 && NR == 0 && (backend.reg_read(ArmConst.UC_ARM_REG_R5).intValue()) == Svc.POST_CALLBACK_SYSCALL_NUMBER) { // postCallback
                int number = backend.reg_read(ArmConst.UC_ARM_REG_R4).intValue();
                Svc svc = svcMemory.getSvc(number);
                if (svc != null) {
                    svc.handlePostCallback(emulator);
                    return;
                }
                backend.emu_stop();
                throw new IllegalStateException("svc number: " + swi);
            }
            if (swi == 0 && NR == 0 && (backend.reg_read(ArmConst.UC_ARM_REG_R5).intValue()) == Svc.PRE_CALLBACK_SYSCALL_NUMBER) { // preCallback
                int number = backend.reg_read(ArmConst.UC_ARM_REG_R4).intValue();
                Svc svc = svcMemory.getSvc(number);
                if (svc != null) {
                    svc.handlePreCallback(emulator);
                    return;
                }
                backend.emu_stop();
                throw new IllegalStateException("svc number: " + swi);
            }
            if (swi != 0) {
                final int svcMax = ARM.isThumb(backend) ? ThumbSvc.SVC_MAX : ArmSvc.SVC_MAX;
                if (swi == svcMax) {
                    throw new PopContextException();
                }
                if (swi == svcMax - 1) {
                    throw new ThreadContextSwitchException();
                }
                Svc svc = svcMemory.getSvc(swi);
                if (svc != null) {
                    syscall = svc.getName();
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, (int) svc.handle(emulator));
                    return;
                }
                backend.emu_stop();
                throw new IllegalStateException("svc number: " + swi);
            }

            if (log.isTraceEnabled()) {
                ARM.showThumbRegs(emulator);
            }

            if (handleSyscall(emulator, NR)) {
                return;
            }

            switch (NR) {
                case 1:
                    exit(emulator);
                    return;
                case 2:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, fork(emulator));
                    return;
                case 3:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, read(emulator));
                    return;
                case 4:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, write(emulator));
                    return;
                case 5:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, withPath(emulator, path -> open(emulator, path, emulator.getContext().getIntArg(1), emulator.getContext().getIntArg(2))));
                    return;
                case 6:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, close(emulator));
                    return;
                case 9:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, link(emulator));
                    return;
                case 10:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, withPath(emulator, path -> unlink(emulator, path, false)));
                    return;
                case 11:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, execve(emulator));
                    return;
                case 12:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, chdir(emulator));
                    return;
                case 15:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, withPath(emulator, path -> chmod(emulator, path, emulator.getContext().getIntArg(1))));
                    return;
                case 19:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, lseek(emulator));
                    return;
                case 26:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, ptrace(emulator));
                    return;
                case  20: // getpid
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, emulator.getPid());
                    return;
                case 224: // gettid
                    Task task = emulator.get(Task.TASK_KEY);
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, task == null ? 0 : task.getId());
                    return;
                case 29:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, pause(emulator));
                    return;
                case 33:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, withPath(emulator, path -> faccessat(emulator, path, emulator.getContext().getIntArg(1))));
                    return;
                case 36: // sync: causes all pending modifications to filesystem metadata and cached file data to be written to the underlying filesystems.
                    return;
                case 37:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, kill(emulator));
                    return;
                case 38:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, rename(emulator));
                    return;
                case 39:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, withPath(emulator, path -> mkdir(emulator, path, emulator.getContext().getIntArg(1))));
                    return;
                case 40: // rmdir
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, withPath(emulator, path -> unlink(emulator, path, true)));
                    return;
                case 41:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, dup(emulator));
                    return;
                case 42:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, pipe(emulator));
                    return;
                case 45:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, brk(emulator));
                    return;
                case 54:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, ioctl(emulator));
                    return;
                case 57:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, setpgid(emulator));
                    return;
                case 60:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, umask(emulator));
                    return;
                case 63:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, dup2(emulator));
                    return;
                case 64:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, getppid(emulator));
                    return;
                case 67:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, sigaction(emulator));
                    return;
                case 72:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, sigsuspend(emulator));
                    return;
                case 73:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, sigpending(emulator, 4));
                    return;
                case 78:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, gettimeofday(emulator));
                    return;
                case 83:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, symlink(emulator));
                    return;
                case 85:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, withPath(emulator, path -> readlink(emulator, path, emulator.getContext().getPointerArg(1), emulator.getContext().getIntArg(2))));
                    return;
                case 88:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, reboot(backend, emulator));
                    return;
                case 91:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, munmap(backend, emulator));
                    return;
                case 92:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, withPath(emulator, path -> truncate(emulator, path, emulator.getContext().getIntArg(1))));
                    return;
                case 93:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, ftruncate(emulator));
                    return;
                case 94:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, fchmod(emulator));
                    return;
                case 96:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, getpriority(emulator));
                    return;
                case 97:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, setpriority(emulator));
                    return;
                case 103:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, syslog(backend, emulator));
                    return;
                case 104:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, setitimer(emulator));
                    return;
                case 105:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, getitimer(emulator));
                    return;
                case 116:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, sysinfo(emulator));
                    return;
                case 118:
                case 148: // fdatasync
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, fsync(emulator));
                    return;
                case 120:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, clone(emulator));
                    return;
                case 122:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, uname(emulator));
                    return;
                case 125:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, mprotect(emulator));
                    return;
                case 126:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, sigprocmask(emulator));
                    return;
                case 175:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, rt_sigprocmask(emulator));
                    return;
                case 132:
                    syscall = "getpgid";
                    break;
                case 133:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, fchdir(emulator));
                    return;
                case 136:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, personality(emulator));
                    return;
                case 140:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, llseek(backend, emulator));
                    return;
                case 142:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, newselect(emulator));
                    return;
                case 143:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, flock(backend));
                    return;
                case 144:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, msync(emulator));
                    return;
                case 146:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, writev(emulator));
                    return;
                case 145:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, readv(emulator));
                    return;
                case 147:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, getsid(emulator));
                    return;
                case 150:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, mlock(emulator));
                    return;
                case 151:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, munlock(emulator));
                    return;
                case 155:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, sched_getparam(emulator));
                    return;
                case 156:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, sched_setscheduler(emulator));
                    return;
                case 157:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, sched_getscheduler(emulator));
                    return;
                case 158:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, sched_yield(emulator));
                    return;
                case 162:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, nanosleep(emulator));
                    return;
                case 163:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, mremap(emulator));
                    return;
                case 168:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, poll(emulator));
                    return;
                case 336:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, ppoll(emulator));
                    return;
                case 172:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, prctl(emulator));
                    return;
                case 176:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, rt_sigpending(emulator));
                    return;
                case 177:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, rt_sigtimedwait(emulator));
                    return;
                case 178:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, rt_sigqueue(emulator));
                    return;
                case 179:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, rt_sigsuspend(emulator));
                    return;
                case 180:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, pread64(emulator));
                    return;
                case 181:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, pwrite64(emulator));
                    return;
                case 190:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, vfork(emulator));
                    return;
                case 114:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, wait4(emulator));
                    return;
                case 183:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, getcwd(emulator));
                    return;
                case 186:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, sigaltstack(emulator));
                    return;
                case 192:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, mmap2(backend, emulator));
                    return;
                case 193:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, withPath(emulator, path -> truncate(emulator, path, getLong(emulator.getContext(), ArmConst.UC_ARM_REG_R2, ArmConst.UC_ARM_REG_R3))));
                    return;
                case 194:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, ftruncate(emulator, emulator.getContext().getIntArg(0), getLong(emulator.getContext(), ArmConst.UC_ARM_REG_R2, ArmConst.UC_ARM_REG_R3)));
                    return;
                case 195:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, withPath(emulator, path -> stat64(emulator, path, emulator.getContext().getPointerArg(1))));
                    return;
                case 196:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, withPath(emulator, path -> lstat64(emulator, path, emulator.getContext().getPointerArg(1))));
                    return;
                case 197:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, fstat(emulator));
                    return;
                case 198:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, chown(emulator, false));
                    return;
                case 199: // getuid
                case 200: // getgid
                case 201: // geteuid
                case 202: // getegid
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, 0);
                    return;
                case 205:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, getgroups(emulator));
                    return;
                case 207:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, fchown(emulator));
                    return;
                case 208:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, setresuid(emulator));
                    return;
                case 210:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, setresgid(emulator));
                    return;
                case 212:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, chown(emulator, true));
                    return;
                case 214:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, setgid(emulator));
                    return;
                case 217:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, getdents64(emulator));
                    return;
                case 220:
                    syscall = "madvise";
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, madvise(emulator));
                    return;
                case 221:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, fcntl(backend, emulator));
                    return;
                case 230:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, lgetxattr(backend, emulator));
                    return;
                case 238:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, tkill(emulator));
                    return;
                case 240:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, futex(emulator));
                    return;
                case 241:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, sched_setaffinity(emulator));
                    return;
                case 242:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, sched_getaffinity(emulator));
                    return;
                case 248:
                    exit_group(emulator);
                    return;
                case 256:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, set_tid_address(emulator));
                    return;
                case 257:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, timer_create(emulator));
                    return;
                case 258:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, timer_settime(emulator));
                    return;
                case 259:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, timer_gettime(emulator));
                    return;
                case 260:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, timer_getoverrun(emulator));
                    return;
                case 261:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, timer_delete(emulator));
                    return;
                case 265:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, clock_nanosleep(emulator));
                    return;
                case 263:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, clock_gettime(emulator));
                    return;
                case 266: {
                    RegisterContext context = emulator.getContext();
                    Pointer pathPointer = context.getPointerArg(0);
                    int size = context.getIntArg(1);
                    Pointer buf = context.getPointerArg(2).setSize(size);
                    String path = pathPointer.getString(0);
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, (int) statfs64(emulator, path, buf));
                    return;
                }
                case 267: {
                    RegisterContext context = emulator.getContext();
                    Pointer buf = context.getPointerArg(2).setSize(context.getIntArg(1));
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, fstatfs64(emulator, context.getIntArg(0), buf));
                    return;
                }
                case 268:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, tgkill(emulator));
                    return;
                case 269:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, withPath(emulator, path -> utimes(emulator, path)));
                    return;
                case 281:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, socket(emulator));
                    return;
                case 282:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, bind(emulator));
                    return;
                case 283:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, connect(backend, emulator));
                    return;
                case 284:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, listen(emulator));
                    return;
                case 285:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, accept(emulator));
                    return;
                case 288:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, socketpair(emulator));
                    return;
                case 286:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, getsockname(emulator));
                    return;
                case 287:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, getpeername(emulator));
                    return;
                case 290:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, sendto(backend, emulator));
                    return;
                case 292:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, recvfrom(emulator));
                    return;
                case 296:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, sendmsg(emulator));
                    return;
                case 297:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, recvmsg(emulator));
                    return;
                case 293:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, shutdown(emulator));
                    return;
                case 294:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, setsockopt(emulator));
                    return;
                case 295:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, getsockopt(emulator));
                    return;
                case 322:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, openat(emulator));
                    return;
                case 323:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, mkdirat(emulator));
                    return;
                case 325:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, fchownat(emulator));
                    return;
                case 327:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, fstatat64(emulator));
                    return;
                case 328:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, unlinkat(emulator));
                    return;
                case 330:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, linkat(emulator));
                    return;
                case 331:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, symlinkat(emulator));
                    return;
                case 332:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, readlinkat(emulator));
                    return;
                case 333:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, fchmodat(emulator));
                    return;
                case 329:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, renameat(emulator));
                    return;
                case 382:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, renameat2(emulator, backend.reg_read(ArmConst.UC_ARM_REG_R4).intValue()));
                    return;
                case 334:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, faccessat(emulator));
                    return;
                case 335:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, pselect6(emulator));
                    return;
                case 345:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, getcpu(emulator));
                    return;
                case 348:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, utimensat(emulator));
                    return;
                case 250: // epoll_create, whose size does not matter
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, epoll_create1(emulator, 0));
                    return;
                case 251:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, epoll_ctl(emulator));
                    return;
                case 252:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, epoll_wait(emulator, null));
                    return;
                case 346: {
                    Arm32RegisterContext context = emulator.getContext();
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, epoll_wait(emulator, context.getR4Pointer()));
                    return;
                }
                case 280: {
                    Arm32RegisterContext context = emulator.getContext();
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, waitid(emulator, context.getR4Pointer()));
                    return;
                }
                case 350:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, timerfd_create(emulator));
                    return;
                case 353:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, timerfd_settime(emulator));
                    return;
                case 354:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, timerfd_gettime(emulator));
                    return;
                case 355:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, signalfd4(emulator));
                    return;
                case 356:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, eventfd2(emulator));
                    return;
                case 357:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, epoll_create1(emulator, emulator.getContext().getIntArg(0)));
                    return;
                case 352:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, fallocate(emulator));
                    return;
                case 358:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, dup3(emulator));
                    return;
                case 359:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, pipe2(emulator));
                    return;
                case 365: {
                    Arm32RegisterContext context = emulator.getContext();
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, recvmmsg(emulator, context.getR4Pointer()));
                    return;
                }
                case 366:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, accept4(emulator));
                    return;
                case 374:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, sendmmsg(emulator));
                    return;
                case 384:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, getrandom(emulator));
                    return;
                case 0xf0002:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, cacheflush(backend));
                    return;
                case 0xf0005:
                    backend.reg_write(ArmConst.UC_ARM_REG_R0, set_tls(backend, emulator));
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

        log.warn("handleInterrupt intno={}, NR={}, svcNumber=0x{}, PC={}, LR={}, syscall={}", intno, NR, Integer.toHexString(swi), pc, emulator.getContext().getLRPointer(), syscall, exception);

        if (exception instanceof RuntimeException) {
            throw (RuntimeException) exception;
        }
    }

    private int clone(Emulator<?> emulator) {
        Arm32RegisterContext context = emulator.getContext();
        return clone(emulator, () -> fork(emulator), context.getR4Pointer(), context.getR5Pointer(), context.getR6Pointer());
    }

    private int tkill(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int tid = context.getIntArg(0);
        int sig = context.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("tkill tid={}, sig={}", tid, sig);
        }
        return 0;
    }

    private int getppid(Emulator<?> emulator) {
        if (log.isDebugEnabled()) {
            log.debug("getppid");
        }
        return emulator.getPid();
    }

    private int mremap(Emulator<?> emulator) {
        Arm32RegisterContext context = emulator.getContext();
        UnidbgPointer old_address = context.getR0Pointer();
        int old_size = context.getR1Int();
        int new_size = context.getR2Int();
        int flags = context.getR3Int();
        UnidbgPointer new_address = context.getR4Pointer();
        return (int) mremap(emulator, old_address, old_size, new_size, flags, new_address);
    }

    protected int ptrace(Emulator<?> emulator) {
        Backend backend = emulator.getBackend();
        int request = backend.reg_read(ArmConst.UC_ARM_REG_R0).intValue();
        int pid = backend.reg_read(ArmConst.UC_ARM_REG_R1).intValue();
        Pointer addr = UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_R2);
        Pointer data = UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_R3);
        log.info("ptrace request=0x{}, pid={}, addr={}, data={}", Integer.toHexString(request), pid, addr, data);
        return 0;
    }

    private int pipe(Emulator<?> emulator) {
        return pipe(emulator, emulator.getContext().getPointerArg(0), 0);
    }

    private int set_tls(Backend backend, Emulator<?> emulator) {
        UnidbgPointer tls = UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_R0);
        if (log.isDebugEnabled()) {
            log.debug("set_tls: {}", tls);
        }
        backend.reg_write(ArmConst.UC_ARM_REG_C13_C0_3, tls.peer);
        return 0;
    }

    /**
     * The guest wrote code by its own stores, which 32-bit code cannot make the instruction cache see itself: the
     * backend drops what it translated or cached of the code there.
     */
    private int cacheflush(Backend backend) {
        long begin = backend.reg_read(ArmConst.UC_ARM_REG_R0).intValue() & 0xffffffffL;
        long end = backend.reg_read(ArmConst.UC_ARM_REG_R1).intValue() & 0xffffffffL;
        int cache = backend.reg_read(ArmConst.UC_ARM_REG_R2).intValue();
        if (log.isDebugEnabled()) {
            log.debug("cacheflush begin=0x{}, end=0x{}, cache={}", Long.toHexString(begin), Long.toHexString(end), cache);
        }
        backend.removeJitCodeCache(begin, end);
        return 0;
    }

    protected int fork(Emulator<?> emulator) {
        if (hasProgramRunner()) {
            return forkProgram(emulator);
        }
        log.info("fork");
        Logger log = LoggerFactory.getLogger(AbstractEmulator.class);
        if (log.isDebugEnabled()) {
            createBreaker(emulator).debug("fork() called");
        }
        emulator.getMemory().setErrno(UnixEmulator.ENOSYS);
        return -1;
    }

    private int flock(Backend backend) {
        int fd = backend.reg_read(ArmConst.UC_ARM_REG_R0).intValue();
        int operation = backend.reg_read(ArmConst.UC_ARM_REG_R1).intValue();
        if (log.isDebugEnabled()) {
            log.debug("flock fd={}, operation={}", fd, operation);
        }
        return 0;
    }

    private int llseek(Backend backend, Emulator<?> emulator) {
        int fd = backend.reg_read(ArmConst.UC_ARM_REG_R0).intValue();
        long offset_high = backend.reg_read(ArmConst.UC_ARM_REG_R1).intValue() & 0xffffffffL;
        long offset_low = backend.reg_read(ArmConst.UC_ARM_REG_R2).intValue() & 0xffffffffL;
        long offset = (offset_high << 32) | offset_low;
        Pointer result = UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_R3);
        int whence = backend.reg_read(ArmConst.UC_ARM_REG_R4).intValue();
        if (log.isDebugEnabled()) {
            log.debug("llseek fd={}, offset_high={}, offset_low={}, result={}, whence={}", fd, offset_high, offset_low, result, whence);
        }

        FileIO io = fdMap.get(fd);
        if (io == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        } else {
            long position = io.lseek(offset, whence);
            if (position < 0) {
                return (int) position;
            }
            result.setLong(0, position);
            return 0;
        }
    }

    /**
     * A call with the path as its first argument, as only 32-bit code has them.
     */
    private int withPath(Emulator<AndroidFileIO> emulator, ToIntFunction<String> call) {
        String path = getPath(emulator, IO.AT_FDCWD, emulator.getContext().getPointerArg(0));
        return path == null ? -1 : call.applyAsInt(path);
    }

    private int rename(Emulator<AndroidFileIO> emulator) {
        String newPath = getPath(emulator, IO.AT_FDCWD, emulator.getContext().getPointerArg(1));
        return newPath == null ? -1 : withPath(emulator, oldPath -> rename(emulator, oldPath, newPath));
    }

    private int chown(Emulator<AndroidFileIO> emulator, boolean follow) {
        RegisterContext context = emulator.getContext();
        return withPath(emulator, path -> chown(emulator, path, context.getIntArg(1), context.getIntArg(2), follow));
    }

    private int link(Emulator<AndroidFileIO> emulator) {
        String newPath = getPath(emulator, IO.AT_FDCWD, emulator.getContext().getPointerArg(1));
        return newPath == null ? -1 : withPath(emulator, path -> link(emulator, path, newPath, false));
    }

    private int symlink(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        return symlink(emulator, context.getPointerArg(0), getPath(emulator, IO.AT_FDCWD, context.getPointerArg(1)));
    }

    private int utimes(Emulator<AndroidFileIO> emulator, String path) {
        RegisterContext context = emulator.getContext();
        Pointer times = context.getPointerArg(1); // two timeval
        FileTime access, modify;
        if (times == null) {
            access = modify = FileTime.from(Instant.now());
        } else {
            access = FileTime.from(Instant.ofEpochSecond(times.getInt(0), times.getInt(4) * 1000L));
            modify = FileTime.from(Instant.ofEpochSecond(times.getInt(8), times.getInt(12) * 1000L));
        }
        return setTimes(emulator, path, access, modify, true);
    }

    private int fallocate(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return fallocate(context.getIntArg(0), context.getIntArg(1), getLong(context, ArmConst.UC_ARM_REG_R2, ArmConst.UC_ARM_REG_R3), getLong(context, ArmConst.UC_ARM_REG_R4, ArmConst.UC_ARM_REG_R5));
    }

    private int newselect(Emulator<?> emulator) {
        Arm32RegisterContext context = emulator.getContext();
        Pointer timeout = context.getR4Pointer(); // a timeval
        long waitMillis = timeout == null ? -1 : timeout.getInt(0) * 1000L + timeout.getInt(4) / 1000;
        return select(emulator, "newselect", context.getIntArg(0), context.getPointerArg(1), context.getPointerArg(2), context.getPointerArg(3), waitMillis, null);
    }

    protected int pselect6(Emulator<?> emulator) {
        Arm32RegisterContext context = emulator.getContext();
        return select(emulator, "pselect6", context.getIntArg(0), context.getPointerArg(1), context.getPointerArg(2), context.getPointerArg(3), toMillis(TimeSpec.createTimeSpec(emulator, context.getR4Pointer())), getSelectMask(context.getR5Pointer()));
    }

    private int poll(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer fds = context.getPointerArg(0);
        int nfds = context.getIntArg(1);
        int timeout = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("poll fds={}, nfds={}, timeout={}", fds, nfds, timeout);
        }
        return poll(emulator, fds, nfds, timeout, null);
    }

    private int syslog(Backend backend, Emulator<?> emulator) {
        int type = backend.reg_read(ArmConst.UC_ARM_REG_R0).intValue();
        Pointer bufp = UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_R1);
        int len = backend.reg_read(ArmConst.UC_ARM_REG_R2).intValue();
        if (log.isDebugEnabled()) {
            log.debug("syslog type={}, bufp={}, len={}", type, bufp, len);
        }
        throw new UnsupportedOperationException();
    }

    private int lgetxattr(Backend backend, Emulator<?> emulator) {
        Pointer path = UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_R0);
        Pointer name = UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_R1);
        Pointer value = UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_R2);
        int size = backend.reg_read(ArmConst.UC_ARM_REG_R3).intValue();
        if (log.isDebugEnabled()) {
            log.debug("lgetxattr path={}, name={}, value={}, size={}", path.getString(0), name.getString(0), value, size);
        }
        throw new UnsupportedOperationException();
    }

    private int reboot(Backend backend, Emulator<?> emulator) {
        int magic = backend.reg_read(ArmConst.UC_ARM_REG_R0).intValue();
        int magic2 = backend.reg_read(ArmConst.UC_ARM_REG_R1).intValue();
        int cmd = backend.reg_read(ArmConst.UC_ARM_REG_R2).intValue();
        Pointer arg = UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_R3);
        if (log.isDebugEnabled()) {
            log.debug("reboot magic={}, magic2={}, cmd={}, arg={}", magic, magic2, cmd, arg);
        }
        emulator.getMemory().setErrno(UnixEmulator.EPERM);
        return -1;
    }

    /**
     * The older call, whose mask has the first 32 signals and comes after two arguments without a use.
     */
    private int sigsuspend(Emulator<?> emulator) {
        return sigsuspend(emulator, emulator.getContext().getIntArg(2) & 0xffffffffL);
    }

    private int recvfrom(Emulator<?> emulator) {
        Arm32RegisterContext context = emulator.getContext();
        return recvfrom(emulator, context.getR0Int(), context.getR1Pointer(), context.getR2Int(), context.getR3Int(), context.getR4Pointer(), context.getR5Pointer());
    }

    private int sendto(Backend backend, Emulator<?> emulator) {
        int sockfd = backend.reg_read(ArmConst.UC_ARM_REG_R0).intValue();
        Pointer buf = UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_R1);
        int len = backend.reg_read(ArmConst.UC_ARM_REG_R2).intValue();
        int flags = backend.reg_read(ArmConst.UC_ARM_REG_R3).intValue();
        Pointer dest_addr = UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_R4);
        int addrlen = backend.reg_read(ArmConst.UC_ARM_REG_R5).intValue();

        return sendto(emulator, sockfd, buf, len, flags, dest_addr, addrlen);
    }

    private int connect(Backend backend, Emulator<?> emulator) {
        int sockfd = backend.reg_read(ArmConst.UC_ARM_REG_R0).intValue();
        Pointer addr = UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_R1);
        int addrlen = backend.reg_read(ArmConst.UC_ARM_REG_R2).intValue();
        return connect(emulator, sockfd, addr, addrlen);
    }

    private int accept(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer addr = context.getPointerArg(1);
        Pointer addrlen = context.getPointerArg(2);
        return accept(emulator, sockfd, addr, addrlen, 0);
    }

    private int getsockopt(Emulator<?> emulator) {
        Arm32RegisterContext context = emulator.getContext();
        return getsockopt(context.getIntArg(0), context.getIntArg(1), context.getIntArg(2), context.getPointerArg(3), context.getR4Pointer());
    }

    private int setsockopt(Emulator<?> emulator) {
        Arm32RegisterContext context = emulator.getContext();
        return setsockopt(context.getIntArg(0), context.getIntArg(1), context.getIntArg(2), context.getPointerArg(3), context.getR4Int());
    }

    private int munmap(Backend backend, Emulator<?> emulator) {
        long timeInMillis = System.currentTimeMillis();
        long start = backend.reg_read(ArmConst.UC_ARM_REG_R0).intValue() & 0xffffffffL;
        long length = backend.reg_read(ArmConst.UC_ARM_REG_R1).intValue() & 0xffffffffL;
        if (start % emulator.getPageSize() != 0) {
            emulator.getMemory().setErrno(UnixEmulator.EINVAL);
            return -1;
        }
        emulator.getMemory().munmap(start, length);
        if (log.isDebugEnabled()) {
            log.debug("munmap start=0x{}, length={}, offset={}, from={}", Long.toHexString(start), length, System.currentTimeMillis() - timeInMillis, UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_LR));
        }
        return 0;
    }

    private int prctl(Emulator<?> emulator) {
        Arm32RegisterContext context = emulator.getContext();
        return prctl(emulator, context.getR0Int(), context.getR1Long(), context.getR2Pointer(), context.getR3Int(), context.getR4Pointer());
    }

    private int fcntl(Backend backend, Emulator<?> emulator) {
        int fd = backend.reg_read(ArmConst.UC_ARM_REG_R0).intValue();
        int cmd = backend.reg_read(ArmConst.UC_ARM_REG_R1).intValue();
        int arg = backend.reg_read(ArmConst.UC_ARM_REG_R2).intValue();
        return fcntl(emulator, fd, cmd, arg);
    }

    private int brk(Emulator<?> emulator) {
        Backend backend = emulator.getBackend();
        long address = backend.reg_read(ArmConst.UC_ARM_REG_R0).intValue() & 0xffffffffL;
        if (log.isDebugEnabled()) {
            log.debug("brk address=0x{}", Long.toHexString(address));
        }
        return emulator.getMemory().brk(address);
    }

    private int mprotect(Emulator<?> emulator) {
        Arm32RegisterContext context = emulator.getContext();
        return mprotect(emulator, context.getR0Long(), context.getR1Long(), context.getR2Int());
    }

    private static final int MMAP2_SHIFT = 12;

    private int mmap2(Backend backend, Emulator<?> emulator) {
        long start = backend.reg_read(ArmConst.UC_ARM_REG_R0).intValue() & 0xffffffffL;
        long length = backend.reg_read(ArmConst.UC_ARM_REG_R1).intValue() & 0xffffffffL;
        int prot = backend.reg_read(ArmConst.UC_ARM_REG_R2).intValue();
        int flags = backend.reg_read(ArmConst.UC_ARM_REG_R3).intValue();
        int fd = backend.reg_read(ArmConst.UC_ARM_REG_R4).intValue();
        long offset = (backend.reg_read(ArmConst.UC_ARM_REG_R5).intValue() & 0xffffffffL) << MMAP2_SHIFT;

        boolean warning = length >= 0x10000000 && prot != UnicornConst.UC_PROT_NONE; // which only reserves the addresses
        if (log.isDebugEnabled() || warning) {
            String msg = "mmap2 start=0x" + Long.toHexString(start) + ", length=" + length + ", prot=0x" + Integer.toHexString(prot) + ", flags=0x" + Integer.toHexString(flags) + ", fd=" + fd + ", offset=" + offset + ", from=" + UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_LR);
            if (warning) {
                log.warn(msg);
                if (log.isDebugEnabled()) {
                    emulator.attach().debug("mmap2 warning");
                }
            } else {
                log.debug(msg);
            }
        }
        return (int) emulator.getMemory().mmap2(start, length, prot, flags, fd, offset);
    }

    private int ioctl(Emulator<?> emulator) {
        Arm32RegisterContext context = emulator.getContext();
        return ioctl(emulator, context.getR0Int(), context.getR1Long(), context.getR2Long());
    }

    private int write(Emulator<?> emulator) {
        Backend backend = emulator.getBackend();
        int fd = backend.reg_read(ArmConst.UC_ARM_REG_R0).intValue();
        Pointer buffer = UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_R1);
        int count = backend.reg_read(ArmConst.UC_ARM_REG_R2).intValue();
        return write(emulator, fd, buffer, count);
    }

    private int read(Emulator<?> emulator) {
        Backend backend = emulator.getBackend();
        int fd = backend.reg_read(ArmConst.UC_ARM_REG_R0).intValue();
        Pointer buffer = UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_R1);
        int count = backend.reg_read(ArmConst.UC_ARM_REG_R2).intValue();
        return read(emulator, fd, buffer, count);
    }

    /**
     * An argument of 64 bits is in an even register and the one after it.
     */
    private static long getLong(RegisterContext context, int low, int high) {
        return context.getIntByReg(low) & 0xffffffffL | (long) context.getIntByReg(high) << 32;
    }

    private int pread64(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return pread(emulator, context.getIntArg(0), context.getPointerArg(1), context.getIntArg(2), getLong(context, ArmConst.UC_ARM_REG_R4, ArmConst.UC_ARM_REG_R5));
    }

    private int pwrite64(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return pwrite(emulator, context.getIntArg(0), context.getPointerArg(1), context.getIntArg(2), getLong(context, ArmConst.UC_ARM_REG_R4, ArmConst.UC_ARM_REG_R5));
    }

}
