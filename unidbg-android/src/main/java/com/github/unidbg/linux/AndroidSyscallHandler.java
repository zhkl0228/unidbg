package com.github.unidbg.linux;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.StopEmulatorException;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.file.AbstractFileIO;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.FileSystem;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.file.linux.LinuxFileSystem;
import com.github.unidbg.file.linux.StatStructure;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.file.ByteArrayFileIO;
import com.github.unidbg.linux.file.DirectoryFileIO;
import com.github.unidbg.linux.file.DriverFileIO;
import com.github.unidbg.linux.file.EpollFD;
import com.github.unidbg.linux.file.EventFD;
import com.github.unidbg.linux.file.InetSocketIO;
import com.github.unidbg.linux.file.LimitedFileIO;
import com.github.unidbg.linux.file.LocalAndroidUdpSocket;
import com.github.unidbg.linux.file.LocalSocketIO;
import com.github.unidbg.linux.file.NetLinkSocket;
import com.github.unidbg.linux.file.NetworkIF;
import com.github.unidbg.linux.file.PipeBuffer;
import com.github.unidbg.linux.file.PipedReadFileIO;
import com.github.unidbg.linux.file.PipedSocketIO;
import com.github.unidbg.linux.file.PipedWriteFileIO;
import com.github.unidbg.linux.file.SignalFD;
import com.github.unidbg.linux.file.SimpleFileIO;
import com.github.unidbg.linux.file.SocketIO;
import com.github.unidbg.linux.file.TcpSocket;
import com.github.unidbg.linux.file.TimerFD;
import com.github.unidbg.linux.file.UdpSocket;
import com.github.unidbg.linux.signal.KernelTimer;
import com.github.unidbg.linux.signal.SigAction;
import com.github.unidbg.linux.signal.SignalEvent;
import com.github.unidbg.linux.signal.SignalFunction;
import com.github.unidbg.linux.signal.SignalInfo;
import com.github.unidbg.linux.signal.SignalTimer;
import com.github.unidbg.linux.signal.SignalTimers;
import com.github.unidbg.linux.signal.Signals;
import com.github.unidbg.linux.struct.Stat32;
import com.github.unidbg.linux.struct.Stat64;
import com.github.unidbg.linux.struct.StatFS32;
import com.github.unidbg.linux.struct.StatFS64;
import com.github.unidbg.linux.struct.StatFS;
import com.github.unidbg.linux.struct.SysInfo32;
import com.github.unidbg.linux.struct.SysInfo64;
import com.github.unidbg.linux.thread.BaklavaThread;
import com.github.unidbg.linux.thread.FutexIndefinitelyWaiter;
import com.github.unidbg.linux.thread.FutexNanoSleepWaiter;
import com.github.unidbg.linux.thread.FutexWaiter;
import com.github.unidbg.linux.thread.KitKatThread;
import com.github.unidbg.linux.thread.MarshmallowThread;
import com.github.unidbg.linux.thread.MaskedPollWaiter;
import com.github.unidbg.linux.thread.MessagesWaiter;
import com.github.unidbg.linux.thread.NanoSleepWaiter;
import com.github.unidbg.linux.thread.PollWaiter;
import com.github.unidbg.linux.thread.ReadWaiter;
import com.github.unidbg.linux.thread.SendMessagesWaiter;
import com.github.unidbg.linux.thread.SignalWaiter;
import com.github.unidbg.linux.thread.WriteWaiter;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.pointer.UnidbgStructure;
import com.github.unidbg.signal.SigSet;
import com.github.unidbg.signal.SignalOps;
import com.github.unidbg.signal.UnixSigSet;
import com.github.unidbg.spi.SyscallHandler;
import com.github.unidbg.thread.MainTask;
import com.github.unidbg.thread.RunnableTask;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadContextSwitchException;
import com.github.unidbg.thread.ThreadDispatcher;
import com.github.unidbg.thread.ThreadTask;
import com.github.unidbg.thread.Waiter;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.UnixSyscallHandler;
import com.github.unidbg.unix.struct.TimeSpec;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import net.dongliu.apk.parser.utils.Pair;
import org.apache.commons.codec.binary.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.ArmConst;

import java.io.File;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.IntConsumer;
import java.util.function.IntSupplier;
import java.util.function.LongSupplier;
import java.util.function.ToIntFunction;
import java.util.stream.IntStream;

public abstract class AndroidSyscallHandler extends UnixSyscallHandler<AndroidFileIO> implements SyscallHandler<AndroidFileIO> {

    private static final Logger log = LoggerFactory.getLogger(AndroidSyscallHandler.class);

    private static final int CLONE_VFORK = 0x4000;

    /**
     * The names of the clone flags, from CLONE_VM, 0x100, a bit each: 0x1000 has none.
     */
    private static final String[] CLONE_FLAGS = {
            "CLONE_VM", "CLONE_FS", "CLONE_FILES", "CLONE_SIGHAND", null, "CLONE_PTRACE", "CLONE_VFORK", "CLONE_PARENT",
            "CLONE_THREAD", "CLONE_NEWNS", "CLONE_SYSVSEM", "CLONE_SETTLS", "CLONE_PARENT_SETTID", "CLONE_CHILD_CLEARTID",
            "CLONE_DETACHED", "CLONE_UNTRACED", "CLONE_CHILD_SETTID", "CLONE_STOPPED"
    };

    /**
     * The names of the clone flags set, for the log.
     */
    private static List<String> cloneFlags(int flags) {
        List<String> list = new ArrayList<>();
        for (int i = 0; i < CLONE_FLAGS.length; i++) {
            if (CLONE_FLAGS[i] != null && (flags & (0x100 << i)) != 0) {
                list.add(CLONE_FLAGS[i]);
            }
        }
        return list;
    }

    /**
     * Whether mremap of the range fails for lying over mappings of different protections. Linux remaps a single VMA,
     * and such mappings are different VMAs, so it fails with EFAULT, where unmapping the range and mapping it again
     * would give all of it the protection of its first mapping. Not seen yet: logged with the mappings, for a sample.
     */
    private boolean mremapSpansProtections(Emulator<?> emulator, long address, int size) {
        long end = address + ARM.alignSize(size, emulator.getPageSize());
        int prot = -1;
        boolean mixed = false;
        StringBuilder maps = new StringBuilder();
        for (MemoryMap map : emulator.getMemory().getMemoryMap()) {
            if (address < map.base + map.size && end > map.base) {
                maps.append(String.format(" 0x%x-0x%x prot=%d", map.base, map.base + map.size, map.prot));
                mixed |= prot != -1 && prot != map.prot;
                prot = map.prot;
            }
        }
        if (mixed) {
            log.warn("mremap over mappings of different protections fails with EFAULT, as on Linux: address=0x{}, size=0x{}, mappings:{}",
                    Long.toHexString(address), Integer.toHexString(size), maps);
        }
        return mixed;
    }

    final SharedMappings sharedMappings = new SharedMappings();

    private static final int MREMAP_MAYMOVE = 1;
    private static final int MREMAP_FIXED = 2;

    /**
     * AT_HWCAP, the features of the CPU that the kernel tells programs of: HWCAP_* in asm/hwcap.h of Linux. A library
     * picks its code by them, so override it for another device, or to have it use the code for any CPU. It is asked once,
     * when the emulator is built.
     */
    protected abstract long getHwcap(Backend backend);

    /**
     * AT_HWCAP2, the features that AT_HWCAP has no room for: HWCAP2_* in asm/hwcap.h of Linux.
     */
    protected long getHwcap2() {
        return 0;
    }

    protected final long mremap(Emulator<?> emulator, UnidbgPointer old_address, int old_size, int new_size, int flags, UnidbgPointer new_address) {
        if (log.isDebugEnabled()) {
            log.debug("mremap old_address={}, old_size={}, new_size={}, flags={}, new_address={}", old_address, old_size, new_size, flags, new_address);
        }
        if (old_size == 0) {
            throw new BackendException("old_size is zero");
        }
        boolean fixed = (flags & MREMAP_FIXED) != 0;
        if ((flags & MREMAP_MAYMOVE) == 0) {
            throw new BackendException("flags=" + flags);
        }

        if (mremapSpansProtections(emulator, old_address.peer, old_size)) {
            return -UnixEmulator.EFAULT;
        }
        Memory memory = emulator.getMemory();
        byte[] data = old_address.getByteArray(0, old_size);
        SharedMappings.Moved shared = sharedMappings.move(old_address.peer, old_address.peer + ARM.alignSize(old_size, emulator.getPageSize()));
        int prot = memory.munmap(old_address.peer, old_size);
        final long address;
        if (fixed) {
            address = memory.mmap2(new_address.peer, new_size, prot, AndroidElfLoader.MAP_ANONYMOUS | AndroidElfLoader.MAP_FIXED, 0, 0);
        } else {
            address = memory.mmap2(0, new_size, prot, AndroidElfLoader.MAP_ANONYMOUS, 0, 0);
        }
        UnidbgPointer pointer = UnidbgPointer.pointer(emulator, address);
        assert pointer != null;
        pointer.write(0, data, 0, data.length);
        if (shared != null) {
            shared.to(pointer.peer, (int) ARM.alignSize(new_size, emulator.getPageSize()));
        }
        return pointer.peer;
    }

    /**
     * What sched_setaffinity gave, a bit for each CPU, 0 before it.
     */
    private long cpuMask;

    final int mlock(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer addr = context.getPointerArg(0);
        int len = context.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("mlock addr={}, len={}", addr, len);
        }
        return 0;
    }

    final int munlock(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer addr = context.getPointerArg(0);
        int len = context.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("munlock addr={}, len={}", addr, len);
        }
        return 0;
    }

    final long sched_setaffinity(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int pid = context.getIntArg(0);
        int cpusetsize = context.getIntArg(1);
        Pointer mask = context.getPointerArg(2);
        long cpus = ByteBuffer.wrap(Arrays.copyOf(mask.getByteArray(0, Math.min(cpusetsize, CPU_MASK_SIZE)), CPU_MASK_SIZE)).order(ByteOrder.LITTLE_ENDIAN).getLong() & getPossibleCpus();
        if (log.isDebugEnabled()) {
            log.debug("sched_setaffinity pid={}, cpusetsize={}, mask={}, cpus=0x{}", pid, cpusetsize, mask, Long.toHexString(cpus));
        }
        if (cpus == 0) {
            return -UnixEmulator.EINVAL;
        }
        cpuMask = cpus;
        return 0;
    }

    final long sched_getaffinity(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int pid = context.getIntArg(0);
        int cpusetsize = context.getIntArg(1);
        Pointer mask = context.getPointerArg(2);
        long cpus = cpuMask == 0 ? getPossibleCpus() : cpuMask;
        if (log.isDebugEnabled()) {
            log.debug("sched_getaffinity pid={}, cpusetsize={}, mask={}, cpus=0x{}", pid, cpusetsize, mask, Long.toHexString(cpus));
        }
        if (cpusetsize < emulator.getPointerSize() || cpusetsize % emulator.getPointerSize() != 0) {
            return -UnixEmulator.EINVAL;
        }
        int size = Math.min(cpusetsize, CPU_MASK_SIZE);
        mask.write(0, ByteBuffer.allocate(CPU_MASK_SIZE).order(ByteOrder.LITTLE_ENDIAN).putLong(cpus).array(), 0, size);
        return size; // of what follows the kernel leaves the clearing to libc.so
    }

    private static final int CPU_MASK_SIZE = 8;

    /**
     * As /proc/stat and /sys/devices/system/cpu of {@link AndroidResolver} have them: the 6 of a Nexus 5X, and 8.
     */
    private long getPossibleCpus() {
        return sdk == BionicLinker.SDK ? 0xff : 0x3f;
    }

    private static final int EFD_SEMAPHORE = 1;
    private static final int EFD_NONBLOCK = IOConstants.O_NONBLOCK;

    final int eventfd2(Emulator<?> emulator) {
        RegisterContext ctx = emulator.getContext();
        int initval = ctx.getIntArg(0);
        int flags = ctx.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("eventfd2 initval={}, flags=0x{}", initval, Integer.toHexString(flags));
        }
        boolean nonblock = (flags & EFD_NONBLOCK) != 0;
        boolean semaphore = (flags & EFD_SEMAPHORE) != 0;
        return openFile(emulator, new EventFD(initval, semaphore, nonblock), "eventfd(" + initval + ")", flags);
    }

    /**
     * @param call which made the file, for the log
     */
    private int openFile(Emulator<?> emulator, AndroidFileIO file, String call, int flags) {
        int fd = getMinFd();
        fdMap.put(fd, file);
        if (verbose) {
            System.out.printf("%s with flags=0x%x fd=%d from %s%n", call, flags, fd, emulator.getContext().getLRPointer());
        }
        return fd;
    }

    private static final int TFD_TIMER_ABSTIME = 1;
    private static final int TFD_TIMER_CANCEL_ON_SET = 2; // means nothing here, where the guest does not set the clock

    final int timerfd_create(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int clock = context.getIntArg(0);
        int flags = context.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("timerfd_create clock={}, flags=0x{}", clock, Integer.toHexString(flags));
        }
        boolean known = clock == CLOCK_REALTIME || clock == CLOCK_MONOTONIC || clock == CLOCK_BOOTTIME || clock == CLOCK_REALTIME_ALARM || clock == CLOCK_BOOTTIME_ALARM;
        if (!known || (flags & ~(IOConstants.O_NONBLOCK | IOConstants.O_CLOEXEC)) != 0) {
            return -UnixEmulator.EINVAL;
        }
        return openFile(emulator, new TimerFD(clock, flags), "timerfd_create(" + clock + ")", flags);
    }

    final int timerfd_settime(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        int flags = context.getIntArg(1);
        Pointer newTimer = context.getPointerArg(2);
        Pointer oldTimer = context.getPointerArg(3);
        TimeSpec interval = TimeSpec.createTimeSpec(emulator, newTimer);
        TimeSpec value = TimeSpec.createTimeSpec(emulator, newTimer.share(interval.size()));
        AndroidFileIO file = fdMap.get(fd);
        if (log.isDebugEnabled()) {
            log.debug("timerfd_settime fd={}, flags=0x{}, interval={}, value={}, oldTimer={}, file={}", fd, Integer.toHexString(flags), interval.toNanos(), value.toNanos(), oldTimer, file);
        }
        if ((flags & ~(TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET)) != 0 || !interval.isValid() || !value.isValid()) {
            return -UnixEmulator.EINVAL;
        }
        if (!(file instanceof TimerFD)) {
            return file == null ? -UnixEmulator.EBADF : -UnixEmulator.EINVAL;
        }
        TimerFD timer = (TimerFD) file;
        if (oldTimer != null) {
            getTimer(emulator, timer, oldTimer);
        }
        long nanos = value.toNanos();
        if (nanos == 0) {
            timer.stop(interval.toNanos());
        } else {
            timer.start((flags & TFD_TIMER_ABSTIME) == 0 ? nanos : nanos - getClockNanos(emulator, timer.getClock()), interval.toNanos());
        }
        return 0;
    }

    final int timerfd_gettime(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        Pointer timer = context.getPointerArg(1);
        AndroidFileIO file = fdMap.get(fd);
        if (log.isDebugEnabled()) {
            log.debug("timerfd_gettime fd={}, timer={}, file={}", fd, timer, file);
        }
        if (!(file instanceof TimerFD)) {
            return file == null ? -UnixEmulator.EBADF : -UnixEmulator.EINVAL;
        }
        getTimer(emulator, (TimerFD) file, timer);
        return 0;
    }

    private static void getTimer(Emulator<?> emulator, TimerFD timer, Pointer pointer) {
        setTimerSpec(emulator, pointer, timer.getIntervalNanos(), timer.getRemainingNanos());
    }

    /**
     * Writes a struct itimerspec, the interval and the time that is left.
     */
    private static void setTimerSpec(Emulator<?> emulator, Pointer pointer, long intervalNanos, long remainingNanos) {
        for (long nanos : new long[]{intervalNanos, remainingNanos}) {
            TimeSpec time = TimeSpec.createTimeSpec(emulator, pointer);
            time.setNanos(nanos);
            time.pack();
            pointer = pointer.share(time.size());
        }
    }

    private static final int SIGSET_SIZE = 8;

    /**
     * @return the file, a new one unless the guest gives one to change the signals of.
     */
    final int signalfd4(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        Pointer set = context.getPointerArg(1);
        int size = context.getIntArg(2);
        int flags = context.getIntArg(3);
        long mask = set.getLong(0);
        if (log.isDebugEnabled()) {
            log.debug("signalfd4 fd={}, mask=0x{}, size={}, flags=0x{}", fd, Long.toHexString(mask), size, Integer.toHexString(flags));
        }
        if (size != SIGSET_SIZE || (flags & ~(IOConstants.O_NONBLOCK | IOConstants.O_CLOEXEC)) != 0) {
            return -UnixEmulator.EINVAL;
        }
        if (fd == -1) {
            return openFile(emulator, new SignalFD(emulator, getSignals(emulator), mask, flags), "signalfd(0x" + Long.toHexString(mask) + ")", flags);
        }
        AndroidFileIO file = fdMap.get(fd);
        if (!(file instanceof SignalFD)) {
            return file == null ? -UnixEmulator.EBADF : -UnixEmulator.EINVAL;
        }
        ((SignalFD) file).setMask(mask);
        return fd;
    }

    protected int sched_setscheduler(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int pid = context.getIntArg(0);
        int policy = context.getIntArg(1);
        Pointer param = context.getPointerArg(2);
        if (log.isDebugEnabled()) {
            log.debug("sched_setscheduler pid={}, policy={}, param={}", pid, policy, param);
        }
        return 0;
    }

    protected int getcwd(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        UnidbgPointer buf = context.getPointerArg(0);
        int size = context.getIntArg(1);
        File workDir = emulator.getFileSystem().createWorkDir();
        String path = workDir.getPath();
        if (log.isDebugEnabled()) {
            log.debug("getcwd buf={}, size={}, path={}", buf, size, path);
        }
        buf.setString(0, ".");
        return (int) buf.peer;
    }

    private static final int SCHED_OTHER = 0;

    protected int sched_getscheduler(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int pid = context.getIntArg(0);
        if (log.isDebugEnabled()) {
            log.debug("sched_getscheduler pid={}", pid);
        }
        return SCHED_OTHER;
    }

    protected int sched_getparam(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int pid = context.getIntArg(0);
        Pointer param = context.getPointerArg(1);
        if (log.isDebugEnabled()) {
            log.debug("sched_getparam pid={}, param={}", pid, param);
        }
        param.setInt(0, ANDROID_PRIORITY_NORMAL);
        return 0;
    }

    protected int sched_yield(Emulator<AndroidFileIO> emulator) {
        if (log.isDebugEnabled()) {
            log.debug("sched_yield");
        }
        if (emulator.getThreadDispatcher().getTaskCount() <= 1) {
            return 0;
        } else {
            throw new ThreadContextSwitchException().setReturnValue(0);
        }
    }

    private static final int ANDROID_PRIORITY_NORMAL = 0; /* most threads run at normal priority */

    protected int getpriority(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int which = context.getIntArg(0);
        int who = context.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("getpriority which={}, who={}", which, who);
        }
        return ANDROID_PRIORITY_NORMAL;
    }

    protected int setpriority(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int which = context.getIntArg(0);
        int who = context.getIntArg(1);
        int prio = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("setpriority which={}, who={}, prio={}", which, who, prio);
        }
        return 0;
    }

    private static final int SIG_BLOCK = 0;
    private static final int SIG_UNBLOCK = 1;
    private static final int SIG_SETMASK = 2;

    @Override
    protected int sigprocmask(Emulator<?> emulator, int how, Pointer set, Pointer oldset) {
        return sigprocmask(emulator, how, set, oldset, emulator.getPointerSize());
    }

    /**
     * The call of 32-bit code with a 64-bit signal set.
     */
    protected int rt_sigprocmask(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return sigprocmask(emulator, context.getIntArg(0), context.getPointerArg(1), context.getPointerArg(2), context.getIntArg(3));
    }

    private int sigprocmask(Emulator<?> emulator, int how, Pointer set, Pointer oldset, int sigsetsize) {
        Task task = emulator.get(Task.TASK_KEY);
        SigSet sigSet = emulator.getThreadDispatcher().getSignalOps(task).getSigMaskSet();
        long old = sigSet == null ? 0 : sigSet.getMask();
        if (oldset != null) {
            setSigSet(oldset, old, sigsetsize);
        }
        if (set == null) {
            return 0;
        }
        long mask = sigsetsize == 4 ? set.getInt(0) & 0xffffffffL : set.getLong(0);
        switch (how) {
            case SIG_BLOCK:
                return setSigMask(emulator, task, old | mask);
            case SIG_UNBLOCK:
                return setSigMask(emulator, task, old & ~mask);
            case SIG_SETMASK:
                return setSigMask(emulator, task, mask);
        }
        return super.sigprocmask(emulator, how, set, oldset);
    }

    private int setSigMask(Emulator<?> emulator, Task task, long mask) {
        return handleSignal(getSignals(emulator).setMask(emulator.getThreadDispatcher().getTask(task.getId()), mask));
    }

    /**
     * Sends a SIGPIPE to the thread that writes to what nobody reads any more.
     *
     * @return whether a handler is to run
     */
    private boolean raisePipeSignal(Emulator<?> emulator, Task thread) {
        Signals signals = getSignals(emulator);
        return signals.send(emulator.getThreadDispatcher().getTask(thread.getId()), signals.createInfo(Signals.SIGPIPE, Signals.SI_USER));
    }

    /**
     * @param handled whether a handler is to run, which it does before the call returns
     */
    private static int handleSignal(boolean handled) {
        if (handled) {
            throw new ThreadContextSwitchException().setReturnValue(0);
        }
        return 0;
    }

    private static void setSigSet(Pointer set, long mask, int sigsetsize) {
        if (sigsetsize == 4) {
            set.setInt(0, (int) mask);
        } else {
            set.setLong(0, mask);
        }
    }

    protected int rt_sigpending(Emulator<AndroidFileIO> emulator) {
        return sigpending(emulator, emulator.getContext().getIntArg(1));
    }

    /**
     * @param sigsetsize 4 for the older call of 32-bit code, which has no argument for it
     */
    protected final int sigpending(Emulator<AndroidFileIO> emulator, int sigsetsize) {
        RegisterContext context = emulator.getContext();
        Pointer set = context.getPointerArg(0);
        if (log.isDebugEnabled()) {
            log.debug("sigpending set={}, sigsetsize={}", set, sigsetsize);
        }
        Task task = emulator.get(Task.TASK_KEY);
        setSigSet(set, getSignals(emulator).getPendingMask(emulator.getThreadDispatcher().getSignalOps(task)), sigsetsize);
        return 0;
    }

    private static final int FUTEX_CMD_MASK = 0x7f;
    private static final int FUTEX_PRIVATE_FLAG = 0x80;
    private static final int FUTEX_CLOCK_REALTIME = 0x100;
    private static final int MUTEX_SHARED_MASK = 0x2000;
    private static final int MUTEX_TYPE_MASK = 0xc000;
    private static final int FUTEX_WAIT = 0;
    private static final int FUTEX_WAKE = 1;
    private static final int FUTEX_FD = 2;
    private static final int FUTEX_REQUEUE = 3;
    private static final int FUTEX_CMP_REQUEUE = 4;
    private static final int FUTEX_WAIT_BITSET = 9; // which FUTEX_WAKE wakes whatever the bits are

    public static final int ETIMEDOUT = 110;

    /**
     * Whether the log has it that the guest waits for a thread that never runs, which it does again and again.
     */
    private boolean waitWarned;

    protected int futex(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer uaddr = context.getPointerArg(0);
        int futex_op = context.getIntArg(1);
        int val = context.getIntArg(2);
        int old = uaddr.getInt(0);
        boolean isPrivate = (futex_op & FUTEX_PRIVATE_FLAG) != 0;
        int cmd = futex_op & FUTEX_CMD_MASK;
        if (log.isDebugEnabled()) {
            log.debug("futex uaddr={}, isPrivate={}, cmd={}, val=0x{}, old=0x{}, LR={}", uaddr, isPrivate, cmd, Integer.toHexString(val), Integer.toHexString(old), context.getLRPointer());
        }

        Task task = emulator.get(Task.TASK_KEY);
        switch (cmd) {
            case FUTEX_WAIT:
            case FUTEX_WAIT_BITSET:
                if (old != val) {
                    return -UnixEmulator.EAGAIN;
                }
                Pointer timeout = context.getPointerArg(3);
                TimeSpec timeSpec = timeout == null ? null : TimeSpec.createTimeSpec(emulator, timeout);
                int mtype = val & MUTEX_TYPE_MASK;
                int shared = val & MUTEX_SHARED_MASK;
                if (log.isDebugEnabled()) {
                    log.debug("futex cmd={}, mtype=0x{}, shared={}, timeSpec={}, test={}, task={}", cmd, Integer.toHexString(mtype), shared, timeSpec, mtype | shared, task);
                }
                if (!threadDispatcherEnabled && timeSpec == null && !waitWarned) {
                    waitWarned = true;
                    log.warn("The guest waits for another thread, which never runs because the thread dispatcher is off, see SyscallHandler.setEnableThreadDispatcher: uaddr={}, val=0x{}, LR={}", uaddr, Integer.toHexString(val), context.getLRPointer());
                }
                RunnableTask runningTask = emulator.getThreadDispatcher().getRunningTask();
                if (threadDispatcherEnabled && runningTask != null) {
                    if (timeSpec == null) {
                        runningTask.setWaiter(emulator, new FutexIndefinitelyWaiter(uaddr, val));
                    } else {
                        long nanos = timeSpec.toNanos();
                        if (cmd == FUTEX_WAIT_BITSET) { // it has the time to wait until
                            nanos = Math.max(nanos - getClockNanos(emulator, (futex_op & FUTEX_CLOCK_REALTIME) != 0 ? CLOCK_REALTIME : CLOCK_MONOTONIC), 0);
                        }
                        runningTask.setWaiter(emulator, new FutexNanoSleepWaiter(uaddr, val, nanos));
                    }
                    throw new ThreadContextSwitchException();
                }
                if (threadDispatcherEnabled && emulator.getThreadDispatcher().getTaskCount() > 1) {
                    throw new ThreadContextSwitchException().setReturnValue(-ETIMEDOUT);
                } else {
                    return 0;
                }
            case FUTEX_WAKE:
                if (log.isDebugEnabled()) {
                    log.debug("futex FUTEX_WAKE val=0x{}, old={}, task={}", Integer.toHexString(val), old, task);
                }
                if (emulator.getThreadDispatcher().getTaskCount() <= 1) {
                    return 0;
                }
                int count = 0;
                for (Task t : emulator.getThreadDispatcher().getTaskList()) {
                    Waiter waiter = t.getWaiter();
                    if (waiter instanceof FutexWaiter) {
                        if (((FutexWaiter) waiter).wakeUp(uaddr)) {
                            if (++count >= val) {
                                break;
                            }
                        }
                    }
                }
                if (count > 0) {
                    throw new ThreadContextSwitchException().setReturnValue(count);
                }
                if (threadDispatcherEnabled && task != null) {
                    throw new ThreadContextSwitchException().setReturnValue(1);
                }
                return 0;
            case FUTEX_CMP_REQUEUE:
                if (log.isDebugEnabled()) {
                    log.debug("futex FUTEX_CMP_REQUEUE val=0x{}, old={}, task={}", Integer.toHexString(val), old, task);
                }
                return 0;
            default:
                if (log.isDebugEnabled()) {
                    emulator.attach().debug("Unsupported futex_op=0x" + Integer.toHexString(futex_op));
                }
                throw new AbstractMethodError("futex_op=0x" + Integer.toHexString(futex_op));
        }
    }

    protected int rt_sigtimedwait(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer set = context.getPointerArg(0);
        Pointer info = context.getPointerArg(1);
        Pointer timeout = context.getPointerArg(2);
        int sigsetsize = context.getIntArg(3);
        SigSet sigSet = new UnixSigSet(set.getLong(0));
        Task task = emulator.get(Task.TASK_KEY);
        if (log.isDebugEnabled()) {
            log.debug("rt_sigtimedwait set={}, info={}, timeout={}, sigsetsize={}, sigSet={}, task={}", set, info, timeout, sigsetsize, sigSet, task);
        }
        Signals signals = getSignals(emulator);
        SignalOps signalOps = emulator.getThreadDispatcher().getSignalOps(task);
        BooleanSupplier ready = () -> (signals.getPendingMask(signalOps) & sigSet.getMask()) != 0;
        IntSupplier take = () -> {
            byte[] taken = signals.take(signalOps, sigSet.getMask());
            if (taken == null) {
                return -UnixEmulator.EAGAIN;
            }
            if (info != null) {
                info.write(0, taken, 0, taken.length);
            }
            return ByteBuffer.wrap(taken).order(ByteOrder.LITTLE_ENDIAN).getInt(); // si_signo
        };
        long waitMillis = timeout == null ? -1 : TimeSpec.createTimeSpec(emulator, timeout).toMillis();
        if (ready.getAsBoolean() || waitMillis == 0) {
            return take.getAsInt();
        }
        if (canWait(emulator) && (waitMillis > 0 || emulator.getThreadDispatcher().getTaskCount() > 1 || signals.getTimers().isRunning())) { // else none can come
            emulator.getThreadDispatcher().getRunningTask().setWaiter(emulator, new SignalWaiter(sigSet, ready, take, waitMillis));
            throw new ThreadContextSwitchException();
        }
        log.info("rt_sigtimedwait set={}, info={}, timeout={}, sigsetsize={}, sigSet={}, task={}", set, info, timeout, sigsetsize, sigSet, task);
        Logger log = LoggerFactory.getLogger(AbstractEmulator.class);
        if (log.isDebugEnabled()) {
            emulator.attach().debug("rt_sigtimedwait sigSet=" + sigSet);
        }
        return 0;
    }

    protected int rt_sigqueue(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int tgid = context.getIntArg(0);
        int sig = context.getIntArg(1);
        UnidbgPointer info = context.getPointerArg(2);
        if (log.isDebugEnabled()) {
            log.debug("rt_sigqueue tgid={}, sig={}", tgid, sig);
        }
        byte[] data = info.getByteArray(0, Signals.SIGINFO_SIZE);
        ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).putInt(sig); // si_signo
        return sendToProcess(emulator, tgid, sig, new SignalInfo(data));
    }

    /**
     * Sends a signal to the process with the pid, which for the guest is the only one there is.
     */
    private int sendToProcess(Emulator<?> emulator, int pid, int sig, SignalInfo info) {
        if (sig < 0 || sig > 64) {
            return -UnixEmulator.EINVAL;
        }
        if (pid != emulator.getPid() && pid != 0) {
            return -UnixEmulator.ESRCH;
        }
        if (sig == 0) { // only checks that the process is there
            return 0;
        }
        return handleSignal(getSignals(emulator).sendToProcess(info));
    }

    protected int setitimer(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int which = context.getIntArg(0);
        Pointer new_value = context.getPointerArg(1);
        Pointer old_value = context.getPointerArg(2);
        long interval = new_value == null ? 0 : getMicros(emulator, new_value);
        long value = new_value == null ? 0 : getMicros(emulator, new_value.share(emulator.getPointerSize() * 2L));
        if (log.isDebugEnabled()) {
            log.debug("setitimer which={}, interval={}us, value={}us, old_value={}, LR={}", which, interval, value, old_value, context.getLRPointer());
        }
        KernelTimer timer = getSignals(emulator).getTimers().getIntervalTimer(which);
        if (timer == null || interval < 0 || value < 0) {
            return -UnixEmulator.EINVAL;
        }
        if (old_value != null) {
            setTimerValue(emulator, timer, old_value);
        }
        if (value == 0) {
            timer.stop(0);
        } else {
            timer.start(TimeUnit.MICROSECONDS.toNanos(value), TimeUnit.MICROSECONDS.toNanos(interval));
        }
        emulator.getThreadDispatcher().limitRun();
        return 0;
    }

    protected int getitimer(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int which = context.getIntArg(0);
        Pointer value = context.getPointerArg(1);
        if (log.isDebugEnabled()) {
            log.debug("getitimer which={}, value={}", which, value);
        }
        KernelTimer timer = getSignals(emulator).getTimers().getIntervalTimer(which);
        if (timer == null) {
            return -UnixEmulator.EINVAL;
        }
        setTimerValue(emulator, timer, value);
        return 0;
    }

    private static final int MICROS_PER_SECOND = 1000000;

    /**
     * @return the microseconds of a struct timeval, negative for one that Linux does not take
     */
    private static long getMicros(Emulator<?> emulator, Pointer time) {
        long seconds = emulator.is64Bit() ? time.getLong(0) : time.getInt(0);
        long micros = emulator.is64Bit() ? time.getLong(8) : time.getInt(4);
        return seconds < 0 || micros < 0 || micros >= MICROS_PER_SECOND ? -1 : TimeUnit.SECONDS.toMicros(seconds) + micros;
    }

    /**
     * Writes a struct itimerval, the interval and the time that is left.
     */
    private static void setTimerValue(Emulator<?> emulator, KernelTimer timer, Pointer pointer) {
        int size = emulator.getPointerSize();
        long offset = 0;
        for (long nanos : new long[]{timer.getIntervalNanos(), timer.getRemainingNanos()}) {
            long micros = nanos == 0 ? 0 : Math.max(TimeUnit.NANOSECONDS.toMicros(nanos), 1); // 0 is for one that does not run
            for (long field : new long[]{micros / MICROS_PER_SECOND, micros % MICROS_PER_SECOND}) {
                if (size == 4) {
                    pointer.setInt(offset, (int) field);
                } else {
                    pointer.setLong(offset, field);
                }
                offset += size;
            }
        }
    }

    protected int timer_create(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int clock = context.getIntArg(0);
        Pointer sevp = context.getPointerArg(1);
        Pointer timer_id = context.getPointerArg(2);
        SignalEvent event = sevp == null ? null : new SignalEvent(emulator, sevp);
        if (log.isDebugEnabled()) {
            log.debug("timer_create clock={}, event={}, timer_id={}, LR={}", clock, event, timer_id, context.getLRPointer());
        }
        int error = checkTimerClock(emulator, clock);
        if (error != 0) {
            return error;
        }
        if (event != null && !(event.isValid() && isThread(emulator, event.getThread()))) {
            return -UnixEmulator.EINVAL;
        }
        LongSupplier runClock = getRunClock(emulator, clock);
        SignalTimers timers = getSignals(emulator).getTimers();
        SignalTimer timer = runClock == null ? timers.create(event, System::nanoTime, () -> getClockNanos(emulator, clock)) : timers.create(event, runClock, runClock);
        timer_id.setInt(0, timer.getId());
        return 0;
    }

    /**
     * Without the thread dispatcher the guest gets the ids of threads that never run.
     *
     * @param tid 0 for the main thread
     */
    private boolean isThread(Emulator<?> emulator, int tid) {
        return !threadDispatcherEnabled || emulator.getThreadDispatcher().getTask(tid) != null;
    }

    private static final int TIMER_ABSTIME = 1;

    protected int timer_settime(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int id = context.getIntArg(0);
        int flags = context.getIntArg(1);
        Pointer newTime = context.getPointerArg(2);
        Pointer oldTime = context.getPointerArg(3);
        TimeSpec interval = TimeSpec.createTimeSpec(emulator, newTime);
        TimeSpec value = TimeSpec.createTimeSpec(emulator, newTime.share(interval.size()));
        SignalTimer timer = getSignals(emulator).getTimers().get(id);
        if (log.isDebugEnabled()) {
            log.debug("timer_settime id={}, flags=0x{}, interval={}, value={}, oldTime={}, timer={}", id, Integer.toHexString(flags), interval.toNanos(), value.toNanos(), oldTime, timer);
        }
        if (timer == null || !interval.isValid() || !value.isValid()) {
            return -UnixEmulator.EINVAL;
        }
        if (oldTime != null) {
            setTimerSpec(emulator, oldTime, timer.getIntervalNanos(), timer.getTimeLeft());
        }
        long nanos = value.toNanos();
        if (nanos == 0) {
            timer.stop(0);
        } else if ((flags & TIMER_ABSTIME) == 0) {
            timer.start(nanos, interval.toNanos());
        } else {
            timer.startAt(nanos, interval.toNanos());
        }
        emulator.getThreadDispatcher().limitRun();
        return 0;
    }

    protected int timer_gettime(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int id = context.getIntArg(0);
        Pointer time = context.getPointerArg(1);
        SignalTimer timer = getSignals(emulator).getTimers().get(id);
        if (log.isDebugEnabled()) {
            log.debug("timer_gettime id={}, time={}, timer={}", id, time, timer);
        }
        if (timer == null) {
            return -UnixEmulator.EINVAL;
        }
        setTimerSpec(emulator, time, timer.getIntervalNanos(), timer.getTimeLeft());
        return 0;
    }

    protected int timer_getoverrun(Emulator<?> emulator) {
        int id = emulator.getContext().getIntArg(0);
        SignalTimer timer = getSignals(emulator).getTimers().get(id);
        if (log.isDebugEnabled()) {
            log.debug("timer_getoverrun id={}, timer={}", id, timer);
        }
        return timer == null ? -UnixEmulator.EINVAL : timer.getOverrun();
    }

    protected int timer_delete(Emulator<?> emulator) {
        int id = emulator.getContext().getIntArg(0);
        SignalTimer timer = getSignals(emulator).getTimers().get(id);
        if (log.isDebugEnabled()) {
            log.debug("timer_delete id={}, timer={}", id, timer);
        }
        if (timer == null) {
            return -UnixEmulator.EINVAL;
        }
        getSignals(emulator).getTimers().delete(timer);
        return 0;
    }

    /**
     * A system call, a function of Java or a breakpoint.
     */
    @SuppressWarnings("unchecked")
    @Override
    public void hook(Backend backend, int intno, int swi, Object user) {
        Emulator<AndroidFileIO> emulator = (Emulator<AndroidFileIO>) user;
        try {
            handleInterrupt(emulator, backend, intno, swi);
        } catch (StopEmulatorException e) {
            return;
        }
        if (intno == ARMEmulator.EXCP_SWI && swi == 0) {
            handleTimers(emulator);
        }
    }

    protected abstract void handleInterrupt(Emulator<AndroidFileIO> emulator, Backend backend, int intno, int swi);

    /**
     * Sends the signals of the timers that have expired while the threads wait. One that has only been started runs
     * first: its handler could not run before its code does.
     */
    @Override
    public void onDispatch(Emulator<?> emulator) {
        Task main = emulator.getThreadDispatcher().getTask(0);
        if (main == null || main.isContextSaved()) {
            expireTimers(emulator);
        }
    }

    /**
     * A child runs on without the other threads, which are those of its parent.
     */
    @Override
    public boolean isPreemptible(Emulator<?> emulator) {
        return !childProcesses.isChild(emulator);
    }

    @Override
    public long getNextSignalNanos() {
        return signals == null ? -1 : signals.getTimers().getNextNanos();
    }

    /**
     * A child runs as the thread of its parent, which gets its signals once the child has ended.
     *
     * @return whether a signal was sent
     */
    private boolean expireTimers(Emulator<?> emulator) {
        return signals != null && !childProcesses.isChild(emulator) && signals.getTimers().expire();
    }

    /**
     * Sends the signals of the timers that have expired, after a system call, whose result the guest has. The threads
     * that get one run first.
     */
    private void handleTimers(Emulator<?> emulator) {
        if (expireTimers(emulator)) {
            emulator.getBackend().emu_stop();
            throw new ThreadContextSwitchException();
        }
    }

    protected int pause(Emulator<?> emulator) {
        if (log.isDebugEnabled()) {
            log.debug("pause LR={}", emulator.getContext().getLRPointer());
        }
        return waitFor(emulator, new PollWaiter(() -> false, () -> -UnixEmulator.EINTR, -1));
    }

    protected int rt_sigsuspend(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return sigsuspend(emulator, context.getPointerArg(0).getLong(0));
    }

    /**
     * Waits for a signal with another mask.
     */
    protected final int sigsuspend(Emulator<?> emulator, long mask) {
        if (log.isDebugEnabled()) {
            log.debug("sigsuspend mask={}, LR={}", new UnixSigSet(mask), emulator.getContext().getLRPointer());
        }
        return waitWithMask(emulator, mask, () -> false, () -> -UnixEmulator.EINTR, -1);
    }

    private int waitWithMask(Emulator<?> emulator, long mask, BooleanSupplier ready, IntSupplier call, long waitMillis) {
        Signals signals = getSignals(emulator);
        Task task = emulator.get(Task.TASK_KEY);
        Task thread = emulator.getThreadDispatcher().getTask(task.getId());
        emulator.getThreadDispatcher().getRunningTask().setWaiter(emulator, new MaskedPollWaiter(signals, thread, ready, call, waitMillis));
        signals.setMask(thread, mask); // which can end the wait at once
        throw new ThreadContextSwitchException();
    }

    @Override
    protected FileResult<AndroidFileIO> createFdDir(int oflags, String pathname) {
        List<DirectoryFileIO.DirectoryEntry> list = new ArrayList<>();
        for (Map.Entry<Integer, AndroidFileIO> entry : fdMap.entrySet()) {
            list.add(new DirectoryFileIO.DirectoryEntry(DirectoryFileIO.DirentType.DT_LNK, entry.getKey().toString()));
        }
        return FileResult.success(new DirectoryFileIO(oflags, pathname, list.toArray(new DirectoryFileIO.DirectoryEntry[0])));
    }

    @Override
    protected FileResult<AndroidFileIO> createTaskDir(Emulator<AndroidFileIO> emulator, int oflags, String pathname) {
        return FileResult.success(new DirectoryFileIO(oflags, pathname, new DirectoryFileIO.DirectoryEntry(false, Integer.toString(emulator.getPid()))));
    }

    protected int fstatfs64(Emulator<AndroidFileIO> emulator, int fd, Pointer buf) {
        AndroidFileIO file = fdMap.get(fd);
        log.debug("fstatfs64 fd={}, file={}, buf={}", fd, file, buf);
        if (file == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        return file.statfs(emulator.is64Bit() ? new StatFS64(buf) : new StatFS32(buf));
    }

    protected long statfs64(Emulator<AndroidFileIO> emulator, String path, Pointer buf) {
        FileResult<AndroidFileIO> result = lookup(emulator, path);
        if (result.isSuccess()) {
            StatFS statFS = emulator.is64Bit() ? new StatFS64(buf) : new StatFS32(buf);
            int ret = result.io.statfs(statFS);
            if (ret != 0) {
                log.info("statfs64 buf={}, path={}, ret={}", buf, path, ret);
            } else {
                if (verbose) {
                    System.out.printf("File statfs '%s' from %s%n", result.io, emulator.getContext().getLRPointer());
                }
                if (log.isDebugEnabled()) {
                    log.debug("statfs64 buf={}, path={}", buf, path);
                }
            }
            return ret;
        } else {
            log.info("statfs64 buf={}, path={}", buf, path);
            emulator.getMemory().setErrno(result.errno);
            return -1;
        }
    }

    protected int pipe2(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return pipe(emulator, context.getPointerArg(0), context.getIntArg(1));
    }

    /**
     * pipe and pipe2, the former without flags.
     */
    final int pipe(Emulator<?> emulator, Pointer pipefd, int flags) {
        try {
            int writefd = getMinFd();
            Pair<AndroidFileIO, AndroidFileIO> pair = getPipePair(emulator, writefd);
            setNonBlock(emulator, pair.getLeft(), flags);
            setNonBlock(emulator, pair.getRight(), flags);
            this.fdMap.put(writefd, pair.getLeft());
            int readfd = getMinFd();
            this.fdMap.put(readfd, pair.getRight());
            pipefd.setInt(0, readfd);
            pipefd.setInt(4, writefd);
            if (log.isDebugEnabled()) {
                log.debug("pipe pipefd={}, flags=0x{}, readfd={}, writefd={}", pipefd, Integer.toHexString(flags), readfd, writefd);
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        return 0;
    }

    protected Pair<AndroidFileIO, AndroidFileIO> getPipePair(Emulator<?> emulator, int writefd) throws IOException {
        PipeBuffer buffer = new PipeBuffer();
        AndroidFileIO writeIO = new PipedWriteFileIO(buffer, writefd);
        AndroidFileIO readIO = new PipedReadFileIO(buffer, writefd);
        log.info("Return default pipe pair.");
        return new Pair<>(writeIO, readIO);
    }

    private static final int AT_SYMLINK_NOFOLLOW = 0x100;
    private static final int AT_REMOVEDIR = 0x200;
    private static final int AT_EMPTY_PATH = 0x1000;

    /**
     * @param dirfd where a path begins that is not absolute, AT_FDCWD or the descriptor of a directory
     * @return the path, or null with errno set
     */
    protected final String getPath(Emulator<?> emulator, int dirfd, Pointer pathname) {
        if (pathname == null) {
            emulator.getMemory().setErrno(UnixEmulator.EFAULT);
            return null;
        }
        String path = pathname.getString(0);
        if (!path.isEmpty() && !path.startsWith("/") && dirfd != IO.AT_FDCWD) {
            AndroidFileIO dir = fdMap.get(dirfd);
            if (dir == null) {
                emulator.getMemory().setErrno(UnixEmulator.EBADF);
                return null;
            }
            if (!(dir instanceof DirectoryFileIO)) {
                emulator.getMemory().setErrno(UnixEmulator.ENOTDIR);
                return null;
            }
            path = dir.getPath() + "/" + path;
        }
        return normalizePath(path);
    }

    /**
     * An empty path stays one, which no file has.
     */
    private static String normalizePath(String path) {
        if (path.isEmpty()) {
            return path;
        }
        List<String> names = new ArrayList<>();
        for (String name : path.split("/")) {
            if ("..".equals(name)) {
                if (!names.isEmpty()) { // else it is the root directory, which is its own parent
                    names.remove(names.size() - 1);
                }
            } else if (!name.isEmpty() && !".".equals(name)) {
                names.add(name);
            }
        }
        boolean absolute = path.startsWith("/");
        if (names.isEmpty()) {
            return absolute ? "/" : ".";
        }
        return (absolute ? "/" : "") + String.join("/", names) + (path.endsWith("/") ? "/" : "");
    }

    /**
     * Finds a file or a device by its name, for a call that does not open it.
     */
    protected final FileResult<AndroidFileIO> lookup(Emulator<AndroidFileIO> emulator, String path) {
        FileResult<AndroidFileIO> result = resolve(emulator, path, IOConstants.O_RDONLY);
        if (result != null && result.isSuccess()) {
            return result;
        }
        AndroidFileIO device = createDriverFileIO(emulator, IOConstants.O_RDONLY, path);
        if (device != null) {
            return FileResult.success(device);
        }
        return result == null ? FileResult.failed(UnixEmulator.ENOENT) : result;
    }

    protected int fchmodat(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int dirfd = context.getIntArg(0);
        String path = getPath(emulator, dirfd, context.getPointerArg(1));
        return path == null ? -1 : chmod(emulator, path, context.getIntArg(2));
    }

    final int chmod(Emulator<AndroidFileIO> emulator, String path, int mode) {
        if (log.isDebugEnabled()) {
            log.debug("chmod path={}, mode=0{}", path, Integer.toOctalString(mode));
        }
        FileResult<AndroidFileIO> result = lookup(emulator, path);
        return result.isSuccess() ? chmod(emulator, result.io, mode) : -result.errno;
    }

    private int chmod(Emulator<?> emulator, AndroidFileIO file, int mode) {
        Inode inode = file.getInode(emulator);
        if (inode != null) {
            inode.setMode(mode & 07777);
        }
        return 0;
    }

    protected int fchownat(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int dirfd = context.getIntArg(0);
        Pointer pathname = context.getPointerArg(1);
        int owner = context.getIntArg(2);
        int group = context.getIntArg(3);
        int flags = emulator.is64Bit() ? context.getIntArg(4) : context.getIntByReg(ArmConst.UC_ARM_REG_R4);
        if ((flags & AT_EMPTY_PATH) != 0 && pathname.getString(0).isEmpty()) {
            return fchown(emulator, dirfd, owner, group);
        }
        String path = getPath(emulator, dirfd, pathname);
        return path == null ? -1 : chown(emulator, path, owner, group);
    }

    final int chown(Emulator<AndroidFileIO> emulator, String path, int owner, int group) {
        if (log.isDebugEnabled()) {
            log.debug("chown path={}, owner={}, group={}", path, owner, group);
        }
        FileResult<AndroidFileIO> result = lookup(emulator, path);
        return result.isSuccess() ? chown(emulator, result.io, owner, group) : -result.errno;
    }

    protected int fchown(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return fchown(emulator, context.getIntArg(0), context.getIntArg(1), context.getIntArg(2));
    }

    private int fchown(Emulator<?> emulator, int fd, int owner, int group) {
        if (log.isDebugEnabled()) {
            log.debug("fchown fd={}, owner={}, group={}", fd, owner, group);
        }
        AndroidFileIO file = fdMap.get(fd);
        return file == null ? -UnixEmulator.EBADF : chown(emulator, file, owner, group);
    }

    private int chown(Emulator<?> emulator, AndroidFileIO file, int owner, int group) {
        Inode inode = file.getInode(emulator);
        if (inode != null) {
            inode.setOwner(owner, group);
        }
        return 0;
    }

    protected int readlinkat(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int dirfd = context.getIntArg(0);
        String path = getPath(emulator, dirfd, context.getPointerArg(1));
        return path == null ? -1 : readlink(emulator, path, context.getPointerArg(2), context.getIntArg(3));
    }

    /**
     * Gives the target without a zero at the end, as much of it as fits.
     */
    @Override
    protected int readlink(Emulator<?> emulator, String path, Pointer buf, int bufSize) {
        if (log.isDebugEnabled()) {
            log.debug("readlink path={}, buf={}, bufSize={}", path, buf, bufSize);
        }
        if (bufSize <= 0) {
            return -UnixEmulator.EINVAL;
        }
        String target = readlink(emulator, path);
        if (target == null) {
            FileResult<AndroidFileIO> result = lookup((AndroidEmulator) emulator, path);
            return result.isSuccess() ? -UnixEmulator.EINVAL : -result.errno;
        }
        byte[] data = target.getBytes(StandardCharsets.UTF_8);
        int length = Math.min(data.length, bufSize);
        buf.write(0, data, 0, length);
        return length;
    }

    /**
     * @return null when the path is no link
     */
    private String readlink(Emulator<?> emulator, String path) {
        int fd = parseProcFd(path, emulator.getPid());
        if (fd >= 0) {
            AndroidFileIO file = fdMap.get(fd);
            return file == null ? null : file.getPath();
        }
        String process = "/proc/" + emulator.getPid() + "/";
        String name = path.startsWith("/proc/self/") ? path.substring("/proc/self/".length()) : path.startsWith(process) ? path.substring(process.length()) : "";
        switch (name) {
            case "exe": // what the process of an app runs
                return "/system/bin/app_process" + (getSdk() < 21 ? "" : emulator.is64Bit() ? "64" : "32");
            case "cwd":
            case "root":
                return "/";
            default:
                return ((LinuxFileSystem) emulator.getFileSystem()).readLink(path);
        }
    }

    protected int mkdirat(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int dirfd = context.getIntArg(0);
        String path = getPath(emulator, dirfd, context.getPointerArg(1));
        return path == null ? -1 : mkdir(emulator, path, context.getIntArg(2));
    }

    /**
     * The calls without a directory before the path are those of 32-bit code only.
     */
    final int mkdir(Emulator<AndroidFileIO> emulator, String path, int mode) {
        int ret;
        if (path.isEmpty()) {
            ret = -UnixEmulator.ENOENT;
        } else if (lookup(emulator, path).isSuccess()) {
            ret = -UnixEmulator.EEXIST; // perhaps from a resolver
        } else {
            ret = emulator.getFileSystem().mkdir(path, mode & 07777 & ~mask);
        }
        if (ret == 0) {
            log.debug("mkdir path={}, mode=0{}", path, Integer.toOctalString(mode));
        } else {
            log.info("mkdir path={}, mode=0{}, ret={}", path, Integer.toOctalString(mode), ret);
        }
        return ret;
    }

    /**
     * The fds are bitmaps, read and written an int of 32 of them at a time.
     */
    private int select(int nfds, Pointer checkfds, Pointer clearfds, boolean checkRead) {
        int count = 0;
        for (int i = 0; i < nfds; i++) {
            int offset = i / 32 * 4;
            int mask = checkfds.getInt(offset);
            if (((mask >> i) & 1) == 1) {
                AndroidFileIO io = fdMap.get(i);
                if (!checkRead || io.canRead()) {
                    count++;
                } else {
                    mask &= ~(1 << i);
                    checkfds.setInt(offset, mask);
                }
            }
        }
        if (count > 0) {
            if (clearfds != null) {
                for (int i = 0; i < nfds; i += 32) {
                    clearfds.setInt(i / 32 * 4, 0);
                }
            }
        }
        return count;
    }

    protected int sigaltstack(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer ss = context.getPointerArg(0);
        Pointer old_ss = context.getPointerArg(1);
        if (log.isDebugEnabled()) {
            log.debug("sigaltstack ss={}, old_ss={}", ss, old_ss);
        }
        return 0;
    }

    private static final int RENAME_NOREPLACE = 1;

    protected int renameat2(Emulator<AndroidFileIO> emulator, int flags) {
        RegisterContext context = emulator.getContext();
        if ((flags & ~RENAME_NOREPLACE) != 0) {
            throw new UnsupportedOperationException("renameat2 flags=0x" + Integer.toHexString(flags));
        }
        String newPath = getPath(emulator, context.getIntArg(2), context.getPointerArg(3));
        if (flags != 0 && newPath != null && lookup(emulator, newPath).isSuccess()) {
            return -UnixEmulator.EEXIST;
        }
        return renameat(emulator);
    }

    protected int renameat(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        String oldPath = getPath(emulator, context.getIntArg(0), context.getPointerArg(1));
        String newPath = getPath(emulator, context.getIntArg(2), context.getPointerArg(3));
        return oldPath == null || newPath == null ? -1 : rename(emulator, oldPath, newPath);
    }

    final int rename(Emulator<AndroidFileIO> emulator, String oldPath, String newPath) {
        int ret;
        if (oldPath.isEmpty() || newPath.isEmpty()) {
            ret = -UnixEmulator.ENOENT;
        } else {
            ret = emulator.getFileSystem().rename(oldPath, newPath);
            if (ret == -UnixEmulator.ENOENT && lookup(emulator, oldPath).isSuccess()) {
                log.warn("rename {} to {}: a resolver gives the file, it is not in the root directory", oldPath, newPath);
                ret = -UnixEmulator.EXDEV; // as for a file that is mounted there, which mv copies then
            }
        }
        if (ret != 0) {
            log.info("rename oldPath={}, newPath={}, ret={}", oldPath, newPath, ret);
        } else {
            log.debug("rename oldPath={}, newPath={}", oldPath, newPath);
        }
        return ret;
    }

    protected int unlinkat(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int flags = context.getIntArg(2);
        if ((flags & ~AT_REMOVEDIR) != 0) {
            return -UnixEmulator.EINVAL;
        }
        String path = getPath(emulator, context.getIntArg(0), context.getPointerArg(1));
        return path == null ? -1 : unlink(emulator, path, flags != 0);
    }

    /**
     * unlink and rmdir
     */
    final int unlink(Emulator<AndroidFileIO> emulator, String path, boolean directory) {
        int ret;
        if (path.isEmpty()) {
            ret = -UnixEmulator.ENOENT;
        } else {
            FileSystem<AndroidFileIO> fileSystem = emulator.getFileSystem();
            ret = directory ? fileSystem.rmdir(path) : fileSystem.unlink(path);
            if (ret == -UnixEmulator.ENOENT && lookup(emulator, path).isSuccess()) {
                log.warn("unlink {}: a resolver gives the file, it is not in the root directory and stays", path);
                ret = 0;
            }
        }
        if (ret != 0) {
            log.info("unlink path={}, directory={}, ret={}", path, directory, ret);
        } else {
            log.debug("unlink path={}, directory={}", path, directory);
        }
        return ret;
    }

    /**
     * @return whether it was a child that exits, whose parent goes on
     */
    private boolean isExitOfChild(Emulator<?> emulator, int status) {
        if (!childProcesses.isChild(emulator)) {
            return false;
        }
        int pid = exitChild(emulator, status);
        emulator.getBackend().reg_write(emulator.is32Bit() ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0, pid);
        return true;
    }

    protected void exit(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int status = context.getIntArg(0);
        if (isExitOfChild(emulator, status)) {
            return;
        }
        Task task = emulator.get(Task.TASK_KEY);
        if (task instanceof ThreadTask) {
            ThreadTask threadTask = (ThreadTask) task;
            threadTask.setExitStatus(status);
            throw new ThreadContextSwitchException().setReturnValue(0);
        }
        getSignals(emulator).getTimers().clear();
        System.out.println("exit status=" + status);
        if (LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
            emulator.attach().debug("exit status=" + status);
        }
        emulator.getBackend().emu_stop();
    }

    private static final int SIG_ERR = -1;

    private Signals signals;

    private Signals getSignals(Emulator<?> emulator) {
        if (signals == null) {
            signals = new Signals(emulator);
        }
        return signals;
    }

    @Override
    public MainTask createSignalHandlerTask(Emulator<?> emulator, int sig) {
        SigAction action = getSignals(emulator).getAction(sig);
        if (action != null && action.hasHandler()) {
            return new SignalFunction(emulator, sig, action);
        }
        return super.createSignalHandlerTask(emulator, sig);
    }

    @Override
    protected int sigaction(Emulator<?> emulator, int signum, Pointer act, Pointer oldact) {
        SigAction action = SigAction.create(emulator, act);
        SigAction oldAction = SigAction.create(emulator, oldact);
        if (log.isDebugEnabled()) {
            log.debug("sigaction signum={}, action={}, oldAction={}", signum, action, oldAction);
        }
        if (action != null && (signum == Signals.SIGKILL || signum == Signals.SIGSTOP)) {
            if (oldAction != null) {
                oldAction.setSaHandler(SIG_ERR);
                oldAction.pack();
            }
            return -UnixEmulator.EINVAL;
        }
        SigAction lastAction = getSignals(emulator).getAction(signum);
        if (action != null) { // else it only asks
            getSignals(emulator).setAction(signum, action);
        }
        if (oldAction != null) {
            if (lastAction == null) {
                oldact.write(0, new byte[oldAction.size()], 0, oldAction.size());
            } else {
                oldAction.setSaHandler(lastAction.getSaHandler());
                oldAction.setSaRestorer(lastAction.getSaRestorer());
                oldAction.setFlags(lastAction.getFlags());
                oldAction.setMask(lastAction.getMask());
                oldAction.pack();
            }
        }
        return 0;
    }

    protected int kill(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int pid = context.getIntArg(0);
        int sig = context.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("kill pid={}, sig={}", pid, sig);
        }
        return sendToProcess(emulator, pid, sig, getSignals(emulator).createInfo(sig, Signals.SI_USER));
    }

    protected int tgkill(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int tgid = context.getIntArg(0);
        int tid = context.getIntArg(1);
        int sig = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("tgkill tgid={}, tid={}, sig={}", tgid, tid, sig);
        }
        if (sig <= 0 || sig > 64) { // 0 only checks that the process is there
            return sig == 0 ? 0 : -UnixEmulator.EINVAL;
        }
        Task task = threadDispatcherEnabled ? emulator.getThreadDispatcher().getTask(tid) : null;
        return handleSignal(task != null && getSignals(emulator).send(task, getSignals(emulator).createInfo(sig, Signals.SI_TKILL)));
    }

    protected int set_tid_address(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer tidptr = context.getPointerArg(0);
        if (log.isDebugEnabled()) {
            log.debug("set_tid_address tidptr={}", tidptr);
        }
        Task task = emulator.get(Task.TASK_KEY);
        if (task instanceof MarshmallowThread) {
            MarshmallowThread thread = (MarshmallowThread) task;
            thread.set_tid_address(tidptr);
        }
        return 0;
    }

    private int threadId;

    protected final int incrementThreadId(Emulator<?> emulator) {
        if (threadId == 0) {
            threadId = emulator.getPid();
        }
        return (++threadId) & 0xffff; // http://androidxref.com/6.0.1_r10/xref/bionic/libc/bionic/pthread_mutex.cpp#215
    }

    protected int nanosleep(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer req = context.getPointerArg(0);
        Pointer rem = context.getPointerArg(1);
        TimeSpec timeSpec = TimeSpec.createTimeSpec(emulator, req);
        if (log.isDebugEnabled()) {
            log.debug("nanosleep req={}, rem={}, timeSpec={}", req, rem, timeSpec);
        }
        return timeSpec.isValid() ? sleep(emulator, timeSpec.toNanos(), rem) : -UnixEmulator.EINVAL;
    }

    protected int clock_nanosleep(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int clock = context.getIntArg(0);
        int flags = context.getIntArg(1);
        TimeSpec timeSpec = TimeSpec.createTimeSpec(emulator, context.getPointerArg(2));
        Pointer rem = context.getPointerArg(3);
        if (log.isDebugEnabled()) {
            log.debug("clock_nanosleep clock={}, flags=0x{}, timeSpec={}, rem={}", clock, Integer.toHexString(flags), timeSpec, rem);
        }
        int error = checkTimerClock(emulator, clock);
        if (error != 0 || !timeSpec.isValid()) {
            return error == 0 ? -UnixEmulator.EINVAL : error;
        }
        if (getRunClock(emulator, clock) != null) {
            throw new UnsupportedOperationException("clock_nanosleep clock=" + clock);
        }
        if ((flags & TIMER_ABSTIME) != 0) {
            return sleep(emulator, Math.max(timeSpec.toNanos() - getClockNanos(emulator, clock), 0), null);
        }
        return sleep(emulator, timeSpec.toNanos(), rem);
    }

    /**
     * Also without the thread dispatcher the signal of a timer ends the wait.
     *
     * @param rem gets the time that is left when a signal comes, null for none
     */
    private int sleep(Emulator<?> emulator, long nanos, Pointer rem) {
        RunnableTask runningTask = emulator.getThreadDispatcher().getRunningTask();
        if (runningTask != null && (threadDispatcherEnabled || getSignals(emulator).getTimers().isRunning())) {
            runningTask.setWaiter(emulator, new NanoSleepWaiter(emulator, rem, nanos));
            throw new ThreadContextSwitchException().setReturnValue(0);
        }
        try {
            TimeUnit.NANOSECONDS.sleep(nanos);
        } catch (InterruptedException e) {
            throw new IllegalStateException(e);
        }
        return 0;
    }

    /**
     * The offset and the length have 64 bits, for which 32-bit code has two registers each.
     */
    protected final int fallocate(int fd, int mode, long offset, long len) {
        if (log.isDebugEnabled()) {
            log.debug("fallocate fd={}, mode=0x{}, offset={}, len={}", fd, Integer.toHexString(mode), offset, len);
        }
        AndroidFileIO file = fdMap.get(fd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        if (offset < 0 || len <= 0) {
            return -UnixEmulator.EINVAL;
        }
        return file.fallocate(mode, offset, len);
    }

    /**
     * The strings of a null-terminated array of pointers.
     */
    private static List<String> readStrings(Emulator<?> emulator, Pointer array) {
        List<String> list = new ArrayList<>();
        Pointer pointer;
        while ((pointer = array.getPointer(0)) != null) {
            list.add(pointer.getString(0));
            array = array.share(emulator.getPointerSize());
        }
        return list;
    }

    /**
     * The C library sets errno itself, from what a system call returns: that has to be the negative errno, where the
     * handlers of the calls set errno and return -1.
     */
    public static void returnErrno(Emulator<?> emulator) {
        int errno = ((AndroidElfLoader) emulator.getMemory()).takeSyscallErrno();
        int reg = emulator.is32Bit() ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0;
        Backend backend = emulator.getBackend();
        if (errno != 0 && backend.reg_read(reg).intValue() == -1) {
            backend.reg_write(reg, -errno);
        }
    }

    static long toMillis(TimeSpec timeout) {
        return timeout == null ? -1 : timeout.toMillis();
    }

    /**
     * newselect and pselect6, the call being which of them it is.
     *
     * @param waitMillis negative to wait without a limit
     */
    final int select(Emulator<?> emulator, String call, int nfds, Pointer readfds, Pointer writefds, Pointer exceptfds, long waitMillis, Pointer sigmask) {
        int size = (nfds - 1) / 8 + 1;
        UnidbgPointer lr = emulator.getContext().getLRPointer();
        if (log.isDebugEnabled()) {
            log.debug("{} nfds={}, readfds={}, writefds={}, exceptfds={}, waitMillis={}, LR={}", call, nfds, readfds, writefds, exceptfds, waitMillis, lr);
            if (readfds != null) {
                byte[] data = readfds.getByteArray(0, size);
                Inspector.inspect(data, "readfds");
            }
            if (writefds != null) {
                byte[] data = writefds.getByteArray(0, size);
                Inspector.inspect(data, "writefds");
            }
        }
        if (exceptfds != null) {
            emulator.getMemory().setErrno(UnixEmulator.ENOMEM);
            return -1;
        }
        BitSet read = getFds(readfds, nfds);
        BitSet write = getFds(writefds, nfds);
        if (IntStream.concat(read.stream(), write.stream()).anyMatch(fd -> !fdMap.containsKey(fd))) {
            return -UnixEmulator.EBADF;
        }
        final int readable = AndroidFileIO.POLLIN | AndroidFileIO.POLLHUP | AndroidFileIO.POLLERR;
        final int writable = AndroidFileIO.POLLOUT | AndroidFileIO.POLLERR;
        BooleanSupplier ready = () -> !getReadyFds(write, writable).isEmpty() || !getReadyFds(read, readable).isEmpty();
        IntSupplier result = () -> setReadyFds(readfds, getReadyFds(read, readable), nfds) + setReadyFds(writefds, getReadyFds(write, writable), nfds);
        if (canWait(emulator)) {
            return waitForFiles(emulator, ready, result, waitMillis, sigmask);
        }
        if (IntStream.concat(read.stream(), write.stream()).anyMatch(this::mayStayUnready)) {
            waitInJava(call, ready, waitMillis);
            return result.getAsInt();
        }
        if (writefds != null) {
            int count = select(nfds, writefds, readfds, false);
            if (count > 0) {
                return count;
            }
        }
        if (readfds != null) {
            int count = select(nfds, readfds, writefds, true);
            if (count == 0) {
                try {
                    TimeUnit.SECONDS.sleep(1);
                } catch (InterruptedException e) {
                    throw new IllegalStateException(e);
                }
            }
            return count;
        }
        throw new AbstractMethodError(call + " nfds=" + nfds + ", readfds=null, writefds=" + writefds + ", exceptfds=null, waitMillis=" + waitMillis + ", LR=" + lr);
    }

    /**
     * @return the files in the bitmap of a select, none without one.
     */
    private static BitSet getFds(Pointer fds, int nfds) {
        return fds == null ? new BitSet() : BitSet.valueOf(fds.getByteArray(0, (nfds + 7) / 8)).get(0, nfds);
    }

    /**
     * Such a file is not taken for ready where no other thread of the guest runs: what makes it ready comes from outside,
     * and may never come.
     */
    private boolean mayStayUnready(int fd) {
        AndroidFileIO file = fdMap.get(fd);
        return file instanceof InetSocketIO || file instanceof TimerFD || file instanceof SignalFD;
    }

    private BitSet getReadyFds(BitSet fds, int events) {
        BitSet ready = new BitSet();
        fds.stream().filter(fd -> (fdMap.get(fd).getPollEvents() & events) != 0).forEach(ready::set);
        return ready;
    }

    /**
     * Leaves the files that are ready in the bitmap.
     */
    private static int setReadyFds(Pointer fds, BitSet ready, int nfds) {
        if (fds != null) {
            int size = (nfds + 7) / 8;
            fds.write(0, Arrays.copyOf(ready.toByteArray(), size), 0, size);
        }
        return ready.cardinality();
    }

    /**
     * Whether a call may let the other threads of the guest run while it waits. They all share one Java thread, so none
     * of them runs while the call waits in Java, the one it waits for among them.
     */
    private boolean canWait(Emulator<?> emulator) {
        return threadDispatcherEnabled && emulator.getThreadDispatcher().getRunningTask() != null;
    }

    /**
     * Makes a poll or a select, once a file is ready or the time is up.
     *
     * @param sigmask the signals that the thread blocks while it waits, null for those it blocks anyway
     */
    private int waitForFiles(Emulator<?> emulator, BooleanSupplier ready, IntSupplier call, long waitMillis, Pointer sigmask) {
        if (ready.getAsBoolean()) {
            return call.getAsInt();
        }
        if (sigmask != null) {
            return waitWithMask(emulator, sigmask.getLong(0), askInThread(emulator, ready), call, waitMillis);
        }
        return waitFor(emulator, new PollWaiter(askInThread(emulator, ready), call, waitMillis));
    }

    /**
     * @param data the last argument of pselect6: a struct with the mask of the signals and its size
     */
    static Pointer getSelectMask(Pointer data) {
        return data == null ? null : data.getPointer(0);
    }

    /**
     * Asks as the thread that calls this, whichever runs then: a file with signals has those of the thread.
     */
    private static BooleanSupplier askInThread(Emulator<?> emulator, BooleanSupplier ready) {
        Task thread = emulator.get(Task.TASK_KEY);
        return () -> {
            Task running = emulator.get(Task.TASK_KEY);
            emulator.set(Task.TASK_KEY, thread);
            try {
                return ready.getAsBoolean();
            } finally {
                emulator.set(Task.TASK_KEY, running);
            }
        };
    }

    /**
     * Makes a call that reads from a file, once there is something to read.
     */
    private int waitToRead(Emulator<?> emulator, AndroidFileIO file, IntSupplier call) {
        return waitToRead(emulator, file, 0, call);
    }

    private int waitToRead(Emulator<?> emulator, AndroidFileIO file, int flags, IntSupplier call) {
        return waitToRead(emulator, file, flags, file::canRead, call);
    }

    /**
     * @param flags those of a receive, which can ask not to wait
     */
    private int waitToRead(Emulator<?> emulator, AndroidFileIO file, int flags, BooleanSupplier canRead, IntSupplier call) {
        if (canRead.getAsBoolean()) {
            return call.getAsInt();
        }
        if (isNonBlock(emulator, file, flags)) {
            return failWithoutWaiting(emulator);
        }
        if (!canWait(emulator)) {
            return call.getAsInt();
        }
        return waitFor(emulator, new ReadWaiter(askInThread(emulator, canRead), call, file.getReceiveTimeout(), UnixEmulator.EAGAIN));
    }

    /**
     * @param flags those of a send or a receive, 0 for another call
     * @return whether the call fails where it would have to wait
     */
    private static boolean isNonBlock(Emulator<?> emulator, FileIO file, int flags) {
        return (flags & SocketIO.MSG_DONTWAIT) != 0 || (file.fcntl(emulator, AbstractFileIO.F_GETFL, 0) & IOConstants.O_NONBLOCK) != 0;
    }

    /**
     * EAGAIN, after the other threads have run: the guest may try again and again until one of them has done its part.
     */
    private int failWithoutWaiting(Emulator<?> emulator) {
        if (canWait(emulator)) {
            throw new ThreadContextSwitchException().setReturnValue(-UnixEmulator.EAGAIN);
        }
        return -UnixEmulator.EAGAIN;
    }

    /**
     * Has the thread wait, and makes its call go on once that is over.
     */
    private static int waitFor(Emulator<?> emulator, Waiter waiter) {
        emulator.getThreadDispatcher().getRunningTask().setWaiter(emulator, waiter);
        throw new ThreadContextSwitchException();
    }

    /**
     * @param flags those of a send, 0 for a write
     */
    private WriteWaiter createWriteWaiter(Emulator<?> emulator, LimitedFileIO file, byte[] data, int flags, WriteWaiter.Call call) {
        WriteWaiter waiter = new WriteWaiter(file, data, call);
        if (isNonBlock(emulator, file, flags)) {
            waiter.setDontWait();
        } else if (!canWait(emulator) || childProcesses.isChild(emulator)) { // the parent of a child does not run
            waiter.setBlocksInJava();
        }
        if ((flags & SocketIO.MSG_NOSIGNAL) == 0) {
            Task thread = emulator.get(Task.TASK_KEY);
            waiter.setRaiseSignal(() -> raisePipeSignal(emulator, thread));
        }
        return waiter;
    }

    private int waitToWrite(Emulator<?> emulator, WriteWaiter waiter) {
        if (!waiter.canDispatch()) {
            return waitFor(emulator, waiter);
        }
        int written = waiter.getResult();
        return written == -UnixEmulator.EAGAIN ? failWithoutWaiting(emulator) : written;
    }

    @Override
    protected final int read(Emulator<?> emulator, int fd, Pointer buffer, int count) {
        AndroidFileIO file = fdMap.get(fd);
        if (file == null) {
            return super.read(emulator, fd, buffer, count);
        }
        if (count == 0 && (file instanceof SocketIO || file instanceof PipedReadFileIO)) {
            return 0; // it does not wait for that
        }
        if (count < file.getLeastReadSize()) {
            return -UnixEmulator.EINVAL;
        }
        sharedMappings.writeToFile(emulator, file);
        return waitToRead(emulator, file, () -> super.read(emulator, fd, buffer, count));
    }

    @Override
    protected final int pread(Emulator<?> emulator, int fd, Pointer buffer, int count, long offset) {
        sharedMappings.writeToFile(emulator, fdMap.get(fd));
        return super.pread(emulator, fd, buffer, count, offset);
    }

    @Override
    protected final int write(Emulator<?> emulator, FileIO file, byte[] data) {
        return write(emulator, file, data, written -> onWritten(emulator, file, data, written));
    }

    /**
     * @param onEnd gets what the call returns, which may be after it has waited
     */
    private int write(Emulator<?> emulator, FileIO file, byte[] data, IntConsumer onEnd) {
        if (file instanceof LimitedFileIO) {
            LimitedFileIO limited = (LimitedFileIO) file;
            WriteWaiter waiter = createWriteWaiter(emulator, limited, data, 0, limited::write);
            waiter.setOnEnd(onEnd);
            return waitToWrite(emulator, waiter);
        }
        boolean mapped = sharedMappings.writeToFile(emulator, file);
        int written = file.write(data);
        if (mapped) {
            sharedMappings.readFromFile(emulator, file);
        }
        onEnd.accept(written);
        return written;
    }

    private WriteWaiter createSendWaiter(Emulator<?> emulator, LimitedFileIO file, byte[] data, int flags, Pointer dest_addr, int addrlen) {
        return createWriteWaiter(emulator, file, data, flags,
                (rest, dontWait) -> file.sendto(rest, dontWait ? flags | SocketIO.MSG_DONTWAIT : flags, dest_addr, addrlen));
    }

    @Override
    protected final int sendto(Emulator<?> emulator, FileIO file, byte[] data, int flags, Pointer dest_addr, int addrlen) {
        if (file instanceof LimitedFileIO) {
            return waitToWrite(emulator, createSendWaiter(emulator, (LimitedFileIO) file, data, flags, dest_addr, addrlen));
        }
        return super.sendto(emulator, file, data, flags, dest_addr, addrlen);
    }

    @Override
    protected final int connect(Emulator<?> emulator, FileIO file, Pointer addr, int addrlen) {
        int ret = super.connect(emulator, file, addr, addrlen);
        if ((ret != -UnixEmulator.EINPROGRESS && ret != -UnixEmulator.EALREADY) || isNonBlock(emulator, file, 0)) {
            return ret;
        }
        TcpSocket socket = (TcpSocket) file;
        if (!canWait(emulator)) {
            return socket.waitForConnection() ? socket.connect(addr, addrlen) : ret;
        }
        return waitFor(emulator, new ReadWaiter(() -> !socket.isConnecting(), () -> socket.connect(addr, addrlen), socket.getSendTimeout(), -ret));
    }

    protected final int msync(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        UnidbgPointer addr = context.getPointerArg(0);
        int len = context.getIntArg(1);
        int flags = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("msync addr={}, len={}, flags=0x{}", addr, len, Integer.toHexString(flags));
        }
        sharedMappings.writeToFile(addr.toUIntPeer(), addr.toUIntPeer() + (len & 0xffffffffL));
        return 0;
    }

    @Override
    public void destroy() {
        sharedMappings.close();
        super.destroy();
    }

    private static final int POLLNVAL = 0x20;

    protected final int ppoll(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer fds = context.getPointerArg(0);
        int nfds = context.getIntArg(1);
        Pointer tmo_p = context.getPointerArg(2);
        Pointer sigmask = context.getPointerArg(3);
        if (log.isDebugEnabled()) {
            log.debug("ppoll fds={}, nfds={}, tmo_p={}, sigmask={}", fds, nfds, tmo_p, sigmask);
        }
        return poll(emulator, fds, nfds, toMillis(TimeSpec.createTimeSpec(emulator, tmo_p)), sigmask);
    }

    /**
     * poll and ppoll, which log their arguments themselves.
     *
     * @param waitMillis negative to wait without a limit
     */
    final int poll(Emulator<?> emulator, Pointer fds, int nfds, long waitMillis, Pointer sigmask) {
        if (canWait(emulator)) {
            return waitForFiles(emulator, () -> poll(fds, nfds, true) > 0, () -> poll(fds, nfds, true), waitMillis, sigmask);
        }
        if (IntStream.range(0, nfds).map(i -> fds.getInt(i * 8L)).anyMatch(this::mayStayUnready)) {
            waitInJava("poll", () -> poll(fds, nfds, true) > 0, waitMillis);
            return poll(fds, nfds, true);
        }
        return poll(fds, nfds, false);
    }

    /**
     * @param checkRead false to take each file for ready: nothing would change while the call waits
     */
    private int poll(Pointer fds, int nfds, boolean checkRead) {
        int count = 0;
        for (int i = 0; i < nfds; i++) {
            Pointer pollfd = fds.share(i * 8L);
            int fd = pollfd.getInt(0);
            short events = pollfd.getShort(4); // requested events
            if (log.isDebugEnabled()) {
                log.debug("poll fd={}, events={}", fd, events);
            }
            if (fd < 0) {
                pollfd.setShort(6, (short) 0);
                continue;
            }
            int revents = checkRead ? getReadyEvents(fd, events) : (events & AndroidFileIO.POLLOUT) != 0 ? AndroidFileIO.POLLOUT : events & AndroidFileIO.POLLIN;
            pollfd.setShort(6, (short) revents); // returned events
            if (revents != 0 || !checkRead) {
                count++;
            }
        }
        return count;
    }

    private int getReadyEvents(int fd, short events) {
        AndroidFileIO file = fdMap.get(fd);
        if (file == null) {
            return POLLNVAL;
        }
        return file.getPollEvents() & (events | AndroidFileIO.POLLERR | AndroidFileIO.POLLHUP);
    }

    final int epoll_create1(Emulator<?> emulator, int flags) {
        if (log.isDebugEnabled()) {
            log.debug("epoll_create1 flags=0x{}", Integer.toHexString(flags));
        }
        if ((flags & ~IOConstants.O_CLOEXEC) != 0) {
            throw new UnsupportedOperationException("epoll_create1 flags=0x" + Integer.toHexString(flags));
        }
        return openFile(emulator, new EpollFD(fdMap), "epoll_create1", flags);
    }

    final int epoll_ctl(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int epfd = context.getIntArg(0);
        int op = context.getIntArg(1);
        int fd = context.getIntArg(2);
        Pointer event = context.getPointerArg(3);
        EpollFD epoll = (EpollFD) fdMap.get(epfd);
        AndroidFileIO file = fdMap.get(fd);
        if (log.isDebugEnabled()) {
            log.debug("epoll_ctl epfd={}, op={}, fd={}, event={}, file={}", epfd, op, fd, event, file);
        }
        if (epoll == null || file == null) {
            return -UnixEmulator.EBADF;
        }
        if (file instanceof SimpleFileIO || file instanceof ByteArrayFileIO || file instanceof DirectoryFileIO) {
            return -UnixEmulator.EPERM; // nothing to wait for
        }
        return epoll.control(op, fd, event);
    }

    /**
     * epoll_wait and epoll_pwait, which has a mask for the signals.
     */
    final int epoll_wait(Emulator<?> emulator, Pointer sigmask) {
        RegisterContext context = emulator.getContext();
        int epfd = context.getIntArg(0);
        Pointer events = context.getPointerArg(1);
        int maxevents = context.getIntArg(2);
        int timeout = context.getIntArg(3);
        EpollFD epoll = (EpollFD) fdMap.get(epfd);
        if (log.isDebugEnabled()) {
            log.debug("epoll_wait epfd={}, events={}, maxevents={}, timeout={}, sigmask={}, epoll={}", epfd, events, maxevents, timeout, sigmask, epoll);
        }
        if (epoll == null) {
            return -UnixEmulator.EBADF;
        }
        if (!canWait(emulator)) {
            waitInJava(epoll, epoll::canRead, timeout);
            return epoll.getEvents(events, maxevents);
        }
        return waitForFiles(emulator, epoll::canRead, () -> epoll.getEvents(events, maxevents), timeout, sigmask);
    }

    /**
     * Waits in Java. What makes a file ready has to come from outside: no other thread of the guest runs meanwhile.
     *
     * @param timeout negative to wait without a limit
     */
    private static void waitInJava(Object call, BooleanSupplier ready, long timeout) {
        if (timeout < 0 && !ready.getAsBoolean()) {
            log.warn("{} waits without a limit, and no other thread of the guest runs meanwhile: call setEnableThreadDispatcher(true)", call);
        }
        long startNanos = System.nanoTime();
        while (!ready.getAsBoolean() && (timeout < 0 || TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos) < timeout)) {
            try {
                TimeUnit.MILLISECONDS.sleep(1);
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    protected int getpeername(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer addr = context.getPointerArg(1);
        Pointer addrlen = context.getPointerArg(2);
        if (log.isDebugEnabled()) {
            log.debug("getpeername sockfd={}, addr={}, addrlen={}", sockfd, addr, addrlen);
        }

        FileIO io = fdMap.get(sockfd);
        if (io == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }

        return io.getpeername(addr, addrlen);
    }

    protected int getsockname(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer addr = context.getPointerArg(1);
        Pointer addrlen = context.getPointerArg(2);
        if (log.isDebugEnabled()) {
            log.debug("getsockname sockfd={}, addr={}, addrlen={}", sockfd, addr, addrlen);
        }
        FileIO file = fdMap.get(sockfd);
        if (file == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        return file.getsockname(addr, addrlen);
    }

    final int shutdown(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        int how = context.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("shutdown sockfd={}, how={}", sockfd, how);
        }

        FileIO io = fdMap.get(sockfd);
        if (io == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        return io.shutdown(how);
    }

    protected int accept4(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer addr = context.getPointerArg(1);
        Pointer addrlen = context.getPointerArg(2);
        int flags = context.getIntArg(3);
        return accept(emulator, sockfd, addr, addrlen, flags);
    }

    protected final int accept(Emulator<AndroidFileIO> emulator, int sockfd, Pointer addr, Pointer addrlen, int flags) {
        if (log.isDebugEnabled()) {
            log.debug("accept sockfd={}, addr={}, addrlen={}, flags={}", sockfd, addr, addrlen, flags);
        }

        AndroidFileIO file = fdMap.get(sockfd);
        if (file == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        BooleanSupplier canAccept = file instanceof TcpSocket ? ((TcpSocket) file)::canAccept : file::canRead;
        return waitToRead(emulator, file, 0, canAccept, () -> {
            AndroidFileIO newIO = file.accept(addr, addrlen);
            if (newIO == null) {
                return -1;
            }
            setNonBlock(emulator, newIO, flags);
            int fd = getMinFd();
            fdMap.put(fd, newIO);
            return fd;
        });
    }

    protected final int setsockopt(Emulator<?> emulator, int sockfd, int level, int optname, Pointer optval, int optlen) {
        if (log.isDebugEnabled()) {
            log.debug("setsockopt sockfd={}, level={}, optname={}, optval={}, optlen={}", sockfd, level, optname, optval, optlen);
        }

        FileIO file = fdMap.get(sockfd);
        if (file == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        return file.setsockopt(level, optname, optval, optlen);
    }

    private int sdk;

    @Override
    public void addIOResolver(IOResolver<AndroidFileIO> resolver) {
        super.addIOResolver(resolver);

        if (resolver instanceof AndroidResolver) {
            sdk = ((AndroidResolver) resolver).getSdk();
        }
    }

    /**
     * @return the sdk of the {@link AndroidResolver}, 0 without one.
     */
    public final int getSdk() {
        return sdk;
    }

    /**
     * create AF_UNIX local SOCK_STREAM
     */
    protected AndroidFileIO createLocalSocketIO(Emulator<?> emulator, int sdk) {
        return new LocalSocketIO(emulator, sdk);
    }

    /**
     * @param address of the socket that a service listens at
     * @return the descriptor of the connection, or the error
     */
    final int openLocalSocket(Emulator<?> emulator, Pointer address, int size) {
        AndroidFileIO socket = createLocalSocketIO(emulator, sdk);
        return socket.connect(address, size) == 0 ? openFile(emulator, socket, "connect", IOConstants.O_CLOEXEC) : -1;
    }

    /**
     * The network interfaces native code sees with ioctl and netlink: those of the host that have an IPv4 address.
     * Override this to give others.
     */
    public List<NetworkIF> getNetworkIFs() throws IOException {
        Enumeration<NetworkInterface> enumeration = NetworkInterface.getNetworkInterfaces();
        List<NetworkIF> list = new ArrayList<>();
        while (enumeration.hasMoreElements()) {
            NetworkInterface networkInterface = enumeration.nextElement();
            Enumeration<InetAddress> addressEnumeration = networkInterface.getInetAddresses();
            while (addressEnumeration.hasMoreElements()) {
                InetAddress address = addressEnumeration.nextElement();
                if (address instanceof Inet4Address) {
                    Inet4Address broadcast = null;
                    for (InterfaceAddress interfaceAddress : networkInterface.getInterfaceAddresses()) {
                        if (interfaceAddress.getBroadcast() != null) {
                            broadcast = (Inet4Address) interfaceAddress.getBroadcast();
                            break;
                        }
                    }
                    list.add(new NetworkIF(networkInterface.getIndex(), networkInterface.getName(), (Inet4Address) address, broadcast));
                    break;
                }
            }
        }
        return list;
    }

    protected int socket(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int flags = context.getIntArg(1);
        int fd = socket(emulator, context.getIntArg(0), flags & SocketIO.SOCK_TYPE_MASK, context.getIntArg(2));
        if (fd != -1) {
            setNonBlock(emulator, fdMap.get(fd), flags);
        }
        return fd;
    }

    /**
     * Keeps O_NONBLOCK of the flags a file is made with; SOCK_NONBLOCK is the same value.
     */
    private static void setNonBlock(Emulator<?> emulator, AndroidFileIO file, int flags) {
        if ((flags & IOConstants.O_NONBLOCK) != 0) {
            file.fcntl(emulator, AbstractFileIO.F_SETFL, IOConstants.O_NONBLOCK);
        }
    }

    private int socket(Emulator<?> emulator, int domain, int type, int protocol) {
        log.debug("socket domain={}, type={}, protocol={}", domain, type, protocol);

        if (protocol == SocketIO.IPPROTO_ICMP) {
            throw new UnsupportedOperationException();
        }

        int fd;
        switch (domain) {
            case SocketIO.AF_UNSPEC:
                throw new UnsupportedOperationException();
            case SocketIO.AF_LOCAL:
                switch (type) {
                    case SocketIO.SOCK_STREAM:
                        fd = getMinFd();
                        fdMap.put(fd, createLocalSocketIO(emulator, sdk));
                        return fd;
                    case SocketIO.SOCK_DGRAM:
                        fd = getMinFd();
                        fdMap.put(fd, new LocalAndroidUdpSocket(emulator));
                        return fd;
                    default:
                        emulator.getMemory().setErrno(UnixEmulator.EACCES);
                        return -1;
                }
            case SocketIO.AF_INET:
            case SocketIO.AF_INET6:
                switch (type) {
                    case SocketIO.SOCK_STREAM:
                        fd = getMinFd();
                        fdMap.put(fd, new TcpSocket(emulator, (short) domain));
                        return fd;
                    case SocketIO.SOCK_DGRAM:
                        try {
                            fd = getMinFd();
                            fdMap.put(fd, new UdpSocket(emulator, (short) domain));
                            return fd;
                        } catch (UnsupportedOperationException e) {
                            log.debug("The host has no IPv6", e);
                            return -UnixEmulator.EAFNOSUPPORT;
                        }
                    case SocketIO.SOCK_RAW:
                        throw new UnsupportedOperationException();
                }
                break;
            case SocketIO.AF_NETLINK:
                switch (type) {
                    case SocketIO.SOCK_DGRAM:
                    case SocketIO.SOCK_RAW: // the same for netlink
                        fd = getMinFd();
                        fdMap.put(fd, new NetLinkSocket(emulator));
                        return fd;
                    default:
                        throw new UnsupportedOperationException();
                }
        }
        log.info("socket domain={}, type={}, protocol={}", domain, type, protocol);
        emulator.getMemory().setErrno(UnixEmulator.EAFNOSUPPORT);
        return -1;
    }

    protected final int socketpair(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int domain = context.getIntArg(0);
        int flags = context.getIntArg(1);
        int type = flags & SocketIO.SOCK_TYPE_MASK;
        int protocol = context.getIntArg(2);
        Pointer sv = context.getPointerArg(3);
        log.debug("socketpair domain={}, type={}, protocol={}, sv={}", domain, type, protocol, sv);

        if (protocol != SocketIO.AF_UNSPEC) {
            throw new UnsupportedOperationException();
        }
        if (domain == SocketIO.AF_LOCAL) {
            switch (type) {
                case SocketIO.SOCK_STREAM:
                case SocketIO.SOCK_SEQPACKET: {
                    int fd0 = getMinFd();
                    PipedSocketIO one = new PipedSocketIO(type == SocketIO.SOCK_SEQPACKET);
                    fdMap.put(fd0, one);
                    int fd1 = getMinFd();
                    PipedSocketIO two = new PipedSocketIO(type == SocketIO.SOCK_SEQPACKET);
                    fdMap.put(fd1, two);
                    one.connectPeer(two);
                    setNonBlock(emulator, one, flags);
                    setNonBlock(emulator, two, flags);
                    sv.setInt(0, fd0);
                    sv.setInt(4, fd1);
                    return 0;
                }
                default:
                    break;
            }
        }
        throw new UnsupportedOperationException("domain=" + domain + ", type=" + type + ", LR=" + context.getLRPointer());
    }

    protected void exit_group(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int status = context.getIntArg(0);
        if (isExitOfChild(emulator, status)) {
            return;
        }
        getSignals(emulator).getTimers().clear();
        if (log.isDebugEnabled()) {
            log.debug("exit with code: {}", status, new Exception("exit_group status=" + status));
        } else {
            System.out.println("exit with code: " + status);
        }
        if (LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
            createBreaker(emulator).debug("exit_group status=" + status);
        }
        emulator.getBackend().emu_stop();
    }

    private static final int MADV_DONTNEED = 4;
    private static final int MADV_MERGEABLE = 12;

    protected final int madvise(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        UnidbgPointer address = context.getPointerArg(0);
        int pageSize = emulator.getPageSize();
        long size = (context.getLongArg(1) + pageSize - 1) & -pageSize;
        int advice = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("madvise address={}, size=0x{}, advice={}", address, Long.toHexString(size), advice);
        }
        switch (advice) {
            case MADV_DONTNEED:
                discard(emulator, address, size);
                break;
            case MADV_MERGEABLE:
                break;
            default:
                log.warn("madvise with an advice not seen yet does nothing: address={}, size=0x{}, advice={}, LR={}",
                        address, Long.toHexString(size), advice, context.getLRPointer());
                break;
        }
        return 0;
    }

    /**
     * Anonymous memory given back reads as zero again, which the calloc of jemalloc relies on.
     */
    private void discard(Emulator<?> emulator, UnidbgPointer address, long size) {
        long discarded = 0;
        StringBuilder kept = new StringBuilder();
        for (MemoryMap map : emulator.getMemory().getMemoryMap()) {
            long begin = Math.max(address.peer, map.base);
            long end = Math.min(address.peer + size, map.base + map.size);
            if (begin >= end) {
                continue;
            }
            if (map.anonymous) {
                if (!map.reserved) {
                    address.setMemory(begin - address.peer, end - begin, (byte) 0);
                }
                discarded += end - begin;
            } else {
                kept.append(' ').append(map);
            }
        }
        if (discarded != size) {
            log.warn("madvise MADV_DONTNEED leaves memory that is not anonymous as it is, where Linux reads the file again: address={}, size=0x{}, zeroed=0x{}, LR={}, mappings:{}",
                    address, Long.toHexString(size), Long.toHexString(discarded), emulator.getContext().getLRPointer(), kept);
        }
    }

    private static final int PR_GET_DUMPABLE = 3;
    private static final int PR_SET_DUMPABLE = 4;
    private static final int PR_SET_NAME = 15;
    private static final int PR_GET_NAME = 16;
    private static final int PR_SET_NO_NEW_PRIVS = 38;
    private static final int PR_GET_NO_NEW_PRIVS = 39;
    private static final int PR_SET_THP_DISABLE = 41;
    private static final int BIONIC_PR_SET_VMA = 0x53564d41;
    private static final int PR_SET_PTRACER = 0x59616d61;

    // Once a child of zygote has done setresuid to the uid of the app, its dumpable is that of
    // /proc/sys/fs/suid_dumpable, 0 by default on Android
    private int dumpable = 0;
    private int noNewPrivs = 0;

    /**
     * By the id of the thread. One that is not in it still has the name of the process.
     */
    private final Map<Integer, String> threadNames = new HashMap<>();

    private static final int MAX_THREAD_NAME = 15;

    public final String getThreadName(Emulator<?> emulator, int tid) {
        String name = emulator.getProcessName();
        return threadNames.getOrDefault(tid, name.substring(Math.max(name.length() - MAX_THREAD_NAME, 0))); // the end of it, as Android does
    }

    public final void setThreadName(int tid, String name) {
        threadNames.put(tid, name.substring(0, Math.min(name.length(), MAX_THREAD_NAME)));
    }

    /**
     * @return the id of the thread that runs
     */
    private static int getCurrentThreadId(Emulator<?> emulator) {
        Task task = emulator.get(Task.TASK_KEY);
        return task == null ? emulator.getPid() : task.getId();
    }

    protected final int prctl(Emulator<?> emulator, int option, long arg2, Pointer arg3, int arg4, Pointer arg5) {
        if (log.isDebugEnabled()) {
            log.debug("prctl option=0x{}, arg2=0x{}, task={}", Integer.toHexString(option), Long.toHexString(arg2), emulator.getThreadDispatcher().getRunningTask());
        }
        switch (option) {
            case PR_SET_NAME:
                String threadName = emulator.getContext().getPointerArg(1).getString(0);
                if (log.isDebugEnabled()) {
                    log.debug("prctl set thread name: {}", threadName);
                }
                setThreadName(getCurrentThreadId(emulator), threadName);
                return 0;
            case PR_GET_NAME:
                String name = getThreadName(emulator, getCurrentThreadId(emulator));
                if (log.isDebugEnabled()) {
                    log.debug("prctl get thread name: {}", name);
                }
                Pointer buffer = emulator.getContext().getPointerArg(1);
                buffer.setString(0, name);
                return 0;
            case BIONIC_PR_SET_VMA:
                if (log.isDebugEnabled()) {
                    log.debug("prctl set vma addr={}, len={}, pointer={}, name={}", arg3, arg4, arg5, arg5.getString(0));
                }
                return 0;
            case PR_SET_PTRACER:
                int pid = (int) arg2;
                if (log.isDebugEnabled()) {
                    log.debug("prctl set ptracer: {}", pid);
                }
                return 0;
            case PR_SET_NO_NEW_PRIVS:
                noNewPrivs = (int) arg2;
                return 0;
            case PR_GET_NO_NEW_PRIVS:
                return noNewPrivs;
            case PR_SET_DUMPABLE:
                dumpable = (int) arg2;
                return 0;
            case PR_GET_DUMPABLE:
                return dumpable;
            case PR_SET_THP_DISABLE:
                return 0;
            default:
                throw new UnsupportedOperationException("option=" + option);
        }
    }

    protected int writev(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        byte[] data = gather(emulator, context.getPointerArg(1), context.getIntArg(2));
        if (log.isDebugEnabled()) {
            Inspector.inspect(data, "writev fd=" + fd);
        }

        FileIO file = fdMap.get(fd);
        if (file == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }

        return write(emulator, file, data, written -> {}); // at once, which makes one datagram
    }

    protected int readv(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        Pointer iov = context.getPointerArg(1);
        int iovcnt = context.getIntArg(2);
        AndroidFileIO file = fdMap.get(fd);
        if (hasMessages(file)) {
            int capacity = getCapacity(emulator, iov, iovcnt);
            return waitToRead(emulator, file, () -> scatter(emulator, iov, iovcnt, buffer -> file.read(emulator.getBackend(), buffer, capacity)));
        }

        int pointerSize = emulator.getPointerSize(); // of iov_base, and of iov_len, whose low word is read
        int count = 0;
        for (int i = 0; i < iovcnt; i++) {
            Pointer iov_base = iov.getPointer(i * 2L * pointerSize);
            int iov_len = iov.getInt(i * 2L * pointerSize + pointerSize);
            if (count > 0 && !file.canRead()) {
                break; // only the first read waits
            }
            int read = read(emulator, fd, iov_base, iov_len);
            if (read < 0) {
                return count > 0 ? count : read;
            }
            count += read;
            if (read < iov_len) {
                break;
            }
        }
        return count;
    }

    /**
     * Writes without moving the position of the file.
     */
    protected final int pwrite(Emulator<?> emulator, int fd, Pointer buffer, int count, long offset) {
        if (log.isDebugEnabled()) {
            log.debug("pwrite fd={}, buffer={}, count={}, offset={}, from={}", fd, buffer, count, offset, emulator.getContext().getLRPointer());
        }

        FileIO file = fdMap.get(fd);
        if (file == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        long position = file.lseek(0, FileIO.SEEK_CUR);
        if (position < 0) {
            return (int) position; // a pipe or a socket
        }
        file.lseek(offset, FileIO.SEEK_SET);
        int written = write(emulator, fd, buffer, count);
        file.lseek(position, FileIO.SEEK_SET);
        return written;
    }

    protected int fsync(Emulator<?> emulator) {
        log.debug("fsync fd={}", emulator.getContext().getIntArg(0));
        return 0;
    }

    protected int fchmod(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        int mode = context.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("fchmod fd={}, mode=0{}", fd, Integer.toOctalString(mode));
        }
        AndroidFileIO file = fdMap.get(fd);
        return file == null ? -UnixEmulator.EBADF : chmod(emulator, file, mode);
    }

    private static final int UTIME_NOW = 0x3fffffff;
    private static final int UTIME_OMIT = 0x3ffffffe;

    /**
     * utimensat, and futimens which has no path.
     */
    protected int utimensat(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int dirfd = context.getIntArg(0);
        Pointer pathname = context.getPointerArg(1);
        Pointer times = context.getPointerArg(2);
        FileTime now = FileTime.from(Instant.now()), access = now, modify = now;
        if (times != null) {
            TimeSpec accessTime = TimeSpec.createTimeSpec(emulator, times);
            TimeSpec modifyTime = TimeSpec.createTimeSpec(emulator, times.share(accessTime.size()));
            if (isInvalid(accessTime) || isInvalid(modifyTime)) {
                return -UnixEmulator.EINVAL;
            }
            access = getFileTime(accessTime, now);
            modify = getFileTime(modifyTime, now);
        }
        if (pathname == null) {
            AndroidFileIO file = fdMap.get(dirfd);
            return file == null ? -UnixEmulator.EBADF : setTimes(emulator, file, access, modify);
        }
        String path = getPath(emulator, dirfd, pathname);
        return path == null ? -1 : setTimes(emulator, path, access, modify);
    }

    private static boolean isInvalid(TimeSpec time) {
        long nanos = time.getTvNsec();
        return nanos != UTIME_NOW && nanos != UTIME_OMIT && (nanos < 0 || nanos > 999999999);
    }

    private static FileTime getFileTime(TimeSpec time, FileTime now) {
        long nanos = time.getTvNsec();
        return nanos == UTIME_NOW ? now : nanos == UTIME_OMIT ? null : FileTime.from(Instant.ofEpochSecond(time.getTvSec(), nanos));
    }

    final int setTimes(Emulator<AndroidFileIO> emulator, String path, FileTime access, FileTime modify) {
        log.debug("setTimes path={}, access={}, modify={}", path, access, modify);
        FileResult<AndroidFileIO> result = lookup(emulator, path);
        return result.isSuccess() ? setTimes(emulator, result.io, access, modify) : -result.errno;
    }

    private int setTimes(Emulator<?> emulator, AndroidFileIO file, FileTime access, FileTime modify) {
        Inode inode = file.getInode(emulator);
        if (inode != null) {
            inode.setTimes(access, modify);
        }
        return 0;
    }

    private int mask = 022;

    protected int umask(Emulator<?> emulator) {
        int old = this.mask;
        this.mask = emulator.getContext().getIntArg(0) & 0777;
        log.debug("umask mask=0{}, old=0{}", Integer.toOctalString(mask), Integer.toOctalString(old));
        return old;
    }

    private int persona;

    protected int personality(Emulator<?> emulator) {
        int persona = emulator.getContext().getIntArg(0);
        log.debug("personality persona=0x{}", Integer.toHexString(persona));
        int old = this.persona;
        if (persona != -1) {
            this.persona = persona;
        }
        return old;
    }

    protected int setpgid(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        log.debug("setpgid pid={}, pgid={}", context.getIntArg(0), context.getIntArg(1));
        return 0;
    }

    protected int getsid(Emulator<?> emulator) {
        log.debug("getsid pid={}", emulator.getContext().getIntArg(0));
        return emulator.getPid();
    }

    protected int getgroups(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        log.debug("getgroups size={}, list={}", context.getIntArg(0), context.getPointerArg(1));
        return 0;
    }

    protected int setgid(Emulator<?> emulator) {
        log.debug("setgid gid={}", emulator.getContext().getIntArg(0));
        return 0;
    }

    protected int setresuid(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        log.debug("setresuid ruid={}, euid={}, suid={}", context.getIntArg(0), context.getIntArg(1), context.getIntArg(2));
        return 0;
    }

    protected int setresgid(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        log.debug("setresgid rgid={}, egid={}, sgid={}", context.getIntArg(0), context.getIntArg(1), context.getIntArg(2));
        return 0;
    }

    protected int sysinfo(Emulator<?> emulator) {
        Pointer info = emulator.getContext().getPointerArg(0);
        log.debug("sysinfo info={}", info);
        UnidbgStructure sysInfo = emulator.is32Bit() ? new SysInfo32(info) : new SysInfo64(info);
        sysInfo.pack();
        return 0;
    }

    protected int getcpu(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer cpu = context.getPointerArg(0);
        Pointer node = context.getPointerArg(1);
        log.debug("getcpu cpu={}, node={}", cpu, node);
        if (cpu != null) {
            cpu.setInt(0, 0);
        }
        if (node != null) {
            node.setInt(0, 0);
        }
        return 0;
    }

    private static final int X_OK = 1;

    protected int faccessat(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        String path = getPath(emulator, context.getIntArg(0), context.getPointerArg(1));
        return path == null ? -1 : faccessat(emulator, path, context.getIntArg(2));
    }

    /**
     * The guest is root, who may read and write any file, but execute only one that somebody may.
     */
    protected final int faccessat(Emulator<AndroidFileIO> emulator, String path, int mode) {
        FileResult<AndroidFileIO> result = lookup(emulator, path);
        int ret = result.isSuccess() ? 0 : -result.errno;
        if (ret == 0 && (mode & X_OK) != 0 && !(result.io instanceof DirectoryFileIO)) {
            Inode inode = result.io.getInode(emulator);
            if (inode != null && inode.isNotExecutable()) {
                ret = -UnixEmulator.EACCES;
            }
        }
        log("faccessat path=" + path + ", mode=" + mode + ", ret=" + ret, emulator, ret != 0);
        return ret;
    }

    /**
     * What fails is logged always in 32-bit code, and when verbose in 64-bit code.
     */
    private void log(String msg, Emulator<?> emulator, boolean failed) {
        if (failed && (verbose || emulator.is32Bit())) {
            log.info(msg);
        } else {
            log.debug(msg);
        }
    }

    protected int fstatat64(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int dirfd = context.getIntArg(0);
        Pointer pathname = context.getPointerArg(1);
        Pointer statbuf = context.getPointerArg(2);
        int flags = context.getIntArg(3);
        if ((flags & AT_EMPTY_PATH) != 0 && pathname.getString(0).isEmpty()) {
            return fstat(emulator, dirfd, statbuf);
        }
        String path = getPath(emulator, dirfd, pathname);
        if (path == null) {
            return -1;
        }
        return (flags & AT_SYMLINK_NOFOLLOW) == 0 ? stat64(emulator, path, statbuf) : lstat64(emulator, path, statbuf);
    }

    protected int stat64(Emulator<AndroidFileIO> emulator, String pathname, Pointer statbuf) {
        FileResult<AndroidFileIO> result = lookup(emulator, pathname);
        log("stat64 pathname=" + pathname + ", statbuf=" + statbuf + ", errno=" + result.errno, emulator, !result.isSuccess());
        return result.isSuccess() ? result.io.fstat(emulator, createStat(emulator, statbuf)) : -result.errno;
    }

    /**
     * Tells of a symbolic link itself.
     */
    final int lstat64(Emulator<AndroidFileIO> emulator, String pathname, Pointer statbuf) {
        LinuxFileSystem fileSystem = (LinuxFileSystem) emulator.getFileSystem();
        String target = fileSystem.readLink(pathname);
        if (target == null) {
            return stat64(emulator, pathname, statbuf);
        }
        fileSystem.statLink(pathname, target, createStat(emulator, statbuf));
        return 0;
    }

    private static StatStructure createStat(Emulator<?> emulator, Pointer statbuf) {
        return emulator.is64Bit() ? new Stat64(statbuf) : new Stat32(statbuf);
    }

    /**
     * A file that does not open is logged always in 32-bit code, and when verbose in 64-bit code.
     */
    protected int openat(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int dirfd = context.getIntArg(0);
        String path = getPath(emulator, dirfd, context.getPointerArg(1));
        return path == null ? -1 : open(emulator, path, context.getIntArg(2), context.getIntArg(3));
    }

    /**
     * @param mode the permission bits when the call makes the file
     */
    final int open(Emulator<AndroidFileIO> emulator, String path, int oflags, int mode) {
        if ("/data/misc/zoneinfo/current/tzdata".equals(path) || "/dev/pmsg0".equals(path)) {
            return -UnixEmulator.ENOENT;
        }
        int fd = open(emulator, path, oflags);
        log("open path=" + path + ", oflags=0x" + Integer.toHexString(oflags) + ", mode=0" + Integer.toOctalString(mode) + ", fd=" + fd + ", from=" + emulator.getContext().getLRPointer(), emulator, fd == -1);
        if (fd == -1) {
            return -emulator.getMemory().getLastErrno();
        }
        Inode inode = (oflags & IOConstants.O_CREAT) == 0 ? null : fdMap.get(fd).getInode(emulator);
        if (inode != null) {
            inode.create(mode & 07777 & ~mask);
        }
        return fd;
    }

    protected int getdents64(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        UnidbgPointer dirp = context.getPointerArg(1);
        int size = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("getdents64 fd={}, dirp={}, size={}", fd, dirp, size);
        }

        AndroidFileIO io = fdMap.get(fd);
        if (io == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        } else {
            dirp.setSize(size);
            return io.getdents64(dirp, size);
        }
    }

    protected int fstat(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        Pointer stat = context.getPointerArg(1);
        return fstat(emulator, fd, stat);
    }

    protected int fstat(Emulator<?> emulator, int fd, Pointer stat) {
        AndroidFileIO file = fdMap.get(fd);
        if (file == null) {
            if (log.isDebugEnabled()) {
                log.debug("fstat fd={}, stat={}, errno=" + UnixEmulator.EBADF, fd, stat);
            }

            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        if (log.isDebugEnabled()) {
            log.debug("fstat file={}, stat={}, from={}", file, stat, emulator.getContext().getLRPointer());
        }
        return file.fstat(emulator, createStat(emulator, stat));
    }

    protected final int ioctl(Emulator<?> emulator, int fd, long request, long argp) {
        if (log.isDebugEnabled()) {
            log.debug("ioctl fd={}, request=0x{}, argp=0x{}", fd, Long.toHexString(request), Long.toHexString(argp));
        }

        FileIO file = fdMap.get(fd);
        if (file == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        int ret = file.ioctl(emulator, request, argp);
        if (ret == -1) {
            emulator.getMemory().setErrno(UnixEmulator.ENOTTY);
        }
        return ret;
    }

    protected int dup3(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int oldfd = context.getIntArg(0);
        int newfd = context.getIntArg(1);
        int flags = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("dup3 oldfd={}, newfd={}, flags=0x{}", oldfd, newfd, Integer.toHexString(flags));
        }
        return dup2(emulator, oldfd, newfd);
    }

    protected final int dup2(Emulator<?> emulator, int oldfd, int newfd) {
        FileIO old = fdMap.get(oldfd);
        if (old == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }

        if (oldfd == newfd) {
            return newfd;
        }
        AndroidFileIO _new = (AndroidFileIO) old.dup2();
        removeFile(newfd);
        fdMap.put(newfd, _new);
        return newfd;
    }

    protected final int dup(Emulator<?> emulator) {
        int oldfd = emulator.getContext().getIntArg(0);
        FileIO old = fdMap.get(oldfd);
        if (log.isDebugEnabled()) {
            log.debug("dup oldfd={}, old={}", oldfd, old);
        }
        if (old == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        int newfd = getMinFd();
        fdMap.put(newfd, (AndroidFileIO) old.dup2());
        return newfd;
    }

    @Override
    protected AndroidFileIO createByteArrayFileIO(String pathname, int oflags, byte[] data) {
        return new ByteArrayFileIO(oflags, pathname, data);
    }

    @Override
    protected AndroidFileIO createDriverFileIO(Emulator<?> emulator, int oflags, String pathname) {
        return DriverFileIO.create(emulator, oflags, pathname);
    }

    protected int getrandom(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer buf = context.getPointerArg(0);
        int bufSize = context.getIntArg(1);
        int flags = context.getIntArg(2);
        return getrandom(buf, bufSize, flags);
    }

    /**
     * The functions of bionic that call clone differ in the stack that they give the child. What follows the first four
     * arguments is in other registers in 32-bit code.
     *
     * @param fork that of the subclass
     */
    final int clone(Emulator<?> emulator, IntSupplier fork, Pointer ctid, UnidbgPointer fn, UnidbgPointer arg) {
        RegisterContext context = emulator.getContext();
        int flags = context.getIntArg(0);
        UnidbgPointer child_stack = context.getPointerArg(1);
        Pointer pid = context.getPointerArg(2);
        if (child_stack == null && (flags & CLONE_VFORK) != 0) {
            return vfork(emulator);
        }
        if (child_stack == null && pid == null) {
            // http://androidxref.com/6.0.1_r10/xref/bionic/libc/bionic/fork.cpp#47
            return fork.getAsInt();
        }
        if (child_stack != null && Objects.equals(child_stack.getPointer(0), fn) && Objects.equals(child_stack.getPointer(emulator.getPointerSize()), arg)) {
            // http://androidxref.com/6.0.1_r10/xref/bionic/libc/arch-arm/bionic/__bionic_clone.S#49
            return bionic_clone(emulator, flags, child_stack, pid, context.getPointerArg(3), ctid, fn, arg);
        }
        return pthread_clone(emulator);
    }

    /**
     * A new thread has the name of the one that makes it.
     */
    private int createThreadId(Emulator<?> emulator) {
        int threadId = incrementThreadId(emulator);
        setThreadName(threadId, getThreadName(emulator, getCurrentThreadId(emulator)));
        return threadId;
    }

    /**
     * The clone of KitKat's __pthread_clone, which leaves the function and its argument on the new stack.
     */
    protected int pthread_clone(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int flags = context.getIntArg(0);
        UnidbgPointer child_stack = context.getPointerArg(1);
        List<String> list = cloneFlags(flags);
        int threadId = createThreadId(emulator);

        UnidbgPointer fn = child_stack.getPointer(0);
        child_stack = child_stack.share(emulator.getPointerSize(), 0);
        UnidbgPointer arg = child_stack.getPointer(0);
        child_stack = child_stack.share(emulator.getPointerSize(), 0);

        if (threadDispatcherEnabled) {
            if (emulator.is64Bit()) { // KitKatThread is of ARM32
                throw new UnsupportedOperationException();
            }
            if (verbose) {
                System.out.printf("pthread_clone fn=%s%n", fn);
            }
            emulator.getThreadDispatcher().addThread(new KitKatThread(threadId, emulator.getReturnAddress(), child_stack, fn, arg));
            return threadId;
        }

        log.info("pthread_clone child_stack={}, thread_id={}, fn={}, arg={}, flags={}", child_stack, threadId, fn, arg, list);
        if (LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
            emulator.attach().debug("pthread_clone thread_id=" + threadId + ", fn=" + fn);
        }
        return threadId;
    }

    protected final int bionic_clone(Emulator<?> emulator, int flags, UnidbgPointer child_stack, Pointer pid, UnidbgPointer tls, Pointer ctid, UnidbgPointer fn, UnidbgPointer arg) {
        List<String> list = cloneFlags(flags);
        int threadId = createThreadId(emulator);
        if (log.isDebugEnabled()) {
            log.debug("bionic_clone child_stack={}, thread_id={}, pid={}, tls={}, ctid={}, fn={}, arg={}, flags={}", child_stack, threadId, pid, tls, ctid, fn, arg, list);
        }
        if (threadDispatcherEnabled) {
            if (verbose) {
                System.out.printf("bionic_clone fn=%s, LR=%s%n", fn, emulator.getContext().getLRPointer());
            }
            emulator.getThreadDispatcher().addThread(getSdk() == BionicLinker.SDK ?
                    new BaklavaThread(emulator, fn, arg, ctid, threadId, child_stack.share(2L * emulator.getPointerSize(), 0), tls) : // from which __bionic_clone takes fn and arg
                    new MarshmallowThread(emulator, fn, arg, ctid, threadId));
        }
        ctid.setInt(0, threadId);
        return threadId;
    }

    protected int execve(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer filename = context.getPointerArg(0);
        assert filename != null;
        List<String> args = readStrings(emulator, context.getPointerArg(1));
        List<String> env = readStrings(emulator, context.getPointerArg(2));
        log.info("execve filename={}, args={}, env={}", filename.getString(0), args, env);
        if (emulator.is32Bit() && LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
            createBreaker(emulator).debug("execve: " + filename.getString(0));
        }
        if (programRunner != null && childProcesses.isChild(emulator)) {
            Program program = new Program(filename.getString(0), args, env, fdMap.get(IO.FD_STDOUT), fdMap.get(IO.FD_STDERR));
            try {
                int status = programRunner.run(emulator, program);
                if (status != ProgramRunner.NOT_FOUND) {
                    return exitChild(emulator, status);
                }
            } catch (IOException e) {
                throw new IllegalStateException("run " + program, e);
            }
        }
        log.warn("No ProgramRunner ran the program that the guest starts, see AndroidSyscallHandler.setProgramRunner: filename={}, args={}, LR={}", filename.getString(0), args, context.getLRPointer());
        return -UnixEmulator.ENOENT;
    }

    private final ChildProcesses childProcesses = new ChildProcesses(fdMap);

    private ProgramRunner programRunner;

    /**
     * @param programRunner gets the programs that the guest starts, each of which is not found without one. With it fork
     *                      works too, for a child that does no more than start a program: as with vfork it runs on the
     *                      memory of its parent, which goes on when the child calls execve or _exit.
     */
    public void setProgramRunner(ProgramRunner programRunner) {
        this.programRunner = programRunner;
    }

    @Override
    protected final boolean isOpenElsewhere(AndroidFileIO file) {
        return childProcesses.isOpenInParent(file);
    }

    /**
     * Goes on as a child on the memory of the parent, until it calls execve or _exit: then vfork returns once more, for the
     * parent.
     */
    protected final int vfork(Emulator<?> emulator) {
        return startChild(emulator, false);
    }

    /**
     * fork like vfork, which only works for a child that does no more than start a program.
     */
    final int forkProgram(Emulator<?> emulator) {
        return startChild(emulator, true);
    }

    final boolean hasProgramRunner() {
        return programRunner != null;
    }

    private int startChild(Emulator<?> emulator, boolean ownStack) {
        int pid = incrementThreadId(emulator);
        if (log.isDebugEnabled()) {
            log.debug("start child pid={}, ownStack={}, LR={}", pid, ownStack, emulator.getContext().getLRPointer());
        }
        childProcesses.start(emulator, pid, getSignals(emulator), ownStack);
        emulator.getThreadDispatcher().limitRun();
        return 0;
    }

    /**
     * @return what vfork returns to the parent, that goes on
     */
    private int exitChild(Emulator<?> emulator, int status) {
        status &= 0xff;
        Signals signals = getSignals(emulator);
        int pid = childProcesses.exit(emulator, status, signals);
        emulator.getThreadDispatcher().limitRun();
        if (log.isDebugEnabled()) {
            log.debug("child {} exits with {}", pid, status);
        }
        if (signals.sendToProcess(new SignalInfo(signals.createChildInfo(pid, status)))) {
            throw new ThreadContextSwitchException().setReturnValue(pid);
        }
        return pid;
    }

    /**
     * Children have ended already when their parent goes on.
     */
    protected int wait4(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int pid = context.getIntArg(0);
        Pointer wstatus = context.getPointerArg(1);
        int options = context.getIntArg(2);
        Pointer rusage = context.getPointerArg(3);
        int child = childProcesses.findExited(pid);
        if (log.isDebugEnabled()) {
            log.debug("wait4 pid={}, wstatus={}, options=0x{}, rusage={}, child={}", pid, wstatus, Integer.toHexString(options), rusage, child);
        }
        if (child == 0) {
            return -UnixEmulator.ECHILD;
        }
        int status = childProcesses.takeStatus(child);
        if (wstatus != null) {
            wstatus.setInt(0, status << 8);
        }
        clearUsage(emulator, rusage);
        return child;
    }

    private static void clearUsage(Emulator<?> emulator, Pointer rusage) {
        if (rusage != null) {
            rusage.setMemory(0, 18L * emulator.getPointerSize(), (byte) 0); // two timeval and 14 numbers
        }
    }

    private static final int P_ALL = 0, P_PID = 1, P_PGID = 2;
    private static final int WNOHANG = 1, WSTOPPED = 2, WEXITED = 4, WCONTINUED = 8, WNOWAIT = 0x1000000;

    /**
     * Fills a siginfo, that of the SIGCHLD of the child.
     */
    final int waitid(Emulator<?> emulator, Pointer rusage) {
        RegisterContext context = emulator.getContext();
        int idtype = context.getIntArg(0);
        int id = context.getIntArg(1);
        Pointer info = context.getPointerArg(2);
        int options = context.getIntArg(3);
        if (log.isDebugEnabled()) {
            log.debug("waitid idtype={}, id={}, info={}, options=0x{}, rusage={}", idtype, id, info, Integer.toHexString(options), rusage);
        }
        int events = WEXITED | WSTOPPED | WCONTINUED;
        if ((options & events) == 0 || (options & ~(events | WNOHANG | WNOWAIT)) != 0 ||
                idtype != P_ALL && ((idtype != P_PID && idtype != P_PGID) || id <= 0)) {
            return -UnixEmulator.EINVAL;
        }
        if (idtype == P_PGID) {
            throw new UnsupportedOperationException("waitid for the process group " + id + ", options=0x" + Integer.toHexString(options));
        }
        int child = (options & WEXITED) == 0 ? 0 : childProcesses.findExited(idtype == P_ALL ? 0 : id);
        if (child == 0) {
            return -UnixEmulator.ECHILD;
        }
        int status = childProcesses.getStatus(child);
        if ((options & WNOWAIT) == 0) {
            childProcesses.takeStatus(child);
        }
        if (info != null) {
            Signals signals = getSignals(emulator);
            info.write(0, signals.createChildInfo(child, status), 0, signals.getChildInfoSize());
        }
        clearUsage(emulator, rusage);
        return 0;
    }

    protected int sigprocmask(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int how = context.getIntArg(0);
        Pointer set = context.getPointerArg(1);
        Pointer oldset = context.getPointerArg(2);
        return sigprocmask(emulator, how, set, oldset);
    }

    protected int sigaction(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int signum = context.getIntArg(0);
        Pointer act = context.getPointerArg(1);
        Pointer oldact = context.getPointerArg(2);

        return sigaction(emulator, signum, act, oldact);
    }

    protected int bind(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer addr = context.getPointerArg(1);
        int addrlen = context.getIntArg(2);
        return bind(emulator, sockfd, addr, addrlen);
    }

    protected int listen(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        int backlog = context.getIntArg(1);
        return listen(emulator, sockfd, backlog);
    }

    protected final int recvfrom(Emulator<?> emulator, int sockfd, Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        if (log.isDebugEnabled()) {
            log.debug("recvfrom sockfd={}, buf={}, len={}, flags={}, src_addr={}, addrlen={}", sockfd, buf, len, flags, src_addr, addrlen);
        }
        AndroidFileIO file = fdMap.get(sockfd);
        if (file == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        return waitToRead(emulator, file, flags, () -> file.recvfrom(emulator.getBackend(), buf, len, flags & ~SocketIO.MSG_DONTWAIT, src_addr, addrlen));
    }

    /**
     * The fields of a struct msghdr, each of the size of a pointer. Those that are numbers are read as an int.
     */
    private static final int MSG_NAME = 0, MSG_NAMELEN = 1, MSG_IOV = 2, MSG_IOVLEN = 3, MSG_CONTROL = 4, MSG_CONTROLLEN = 5, MSG_FLAGS = 6;

    protected final int sendmsg(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer msg = context.getPointerArg(1);
        int flags = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("sendmsg sockfd={}, msg={}, flags=0x{}", sockfd, msg, Integer.toHexString(flags));
        }

        FileIO file = fdMap.get(sockfd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        return sendmsg(emulator, file, msg, flags);
    }

    private int sendmsg(Emulator<?> emulator, FileIO file, Pointer msg, int flags) {
        long size = emulator.getPointerSize();
        return sendto(emulator, file, getMessageData(emulator, file, msg), flags, msg.getPointer(MSG_NAME * size), msg.getInt(MSG_NAMELEN * size));
    }

    private static byte[] getMessageData(Emulator<?> emulator, FileIO file, Pointer msg) {
        long size = emulator.getPointerSize();
        byte[] data = gather(emulator, msg.getPointer(MSG_IOV * size), msg.getInt(MSG_IOVLEN * size));
        if (log.isDebugEnabled()) {
            Inspector.inspect(data, "sendmsg file=" + file + ", msg=" + msg);
        }
        int controlLength = msg.getInt(MSG_CONTROLLEN * size);
        if (controlLength != 0) {
            throw new UnsupportedOperationException("sendmsg file=" + file + ", control=" + Hex.encodeHexString(msg.getPointer(MSG_CONTROL * size).getByteArray(0, controlLength)));
        }
        return data;
    }

    private static boolean hasMessages(AndroidFileIO file) {
        return file instanceof SocketIO && ((SocketIO) file).hasMessages();
    }

    protected final int recvmsg(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer msg = context.getPointerArg(1);
        int flags = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("recvmsg sockfd={}, msg={}, flags=0x{}", sockfd, msg, Integer.toHexString(flags));
        }

        AndroidFileIO file = fdMap.get(sockfd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        return waitToRead(emulator, file, flags, () -> recvmsg(emulator, file, msg, flags & ~SocketIO.MSG_DONTWAIT));
    }

    private int recvmsg(Emulator<?> emulator, AndroidFileIO file, Pointer msg, int flags) {
        long size = emulator.getPointerSize();
        Pointer name = msg.getPointer(MSG_NAME * size);
        Pointer iov = msg.getPointer(MSG_IOV * size);
        int iovlen = msg.getInt(MSG_IOVLEN * size);
        int askSize = hasMessages(file) ? SocketIO.MSG_TRUNC : 0;
        int capacity = getCapacity(emulator, iov, iovlen);
        int received = scatter(emulator, iov, iovlen, buffer ->
                file.recvfrom(emulator.getBackend(), buffer, capacity, flags | askSize, name, name == null ? null : msg.share(MSG_NAMELEN * size)));
        if (received < 0) {
            return received;
        }
        msg.setInt(MSG_CONTROLLEN * size, 0);
        msg.setInt(MSG_FLAGS * size, received > capacity ? SocketIO.MSG_TRUNC : 0);
        return (flags & SocketIO.MSG_TRUNC) != 0 ? received : Math.min(received, capacity);
    }

    /**
     * A struct mmsghdr, in units of the size of a pointer: a msghdr, and the number of bytes as an int.
     */
    private static final int MMSG_LEN = 7, MMSG_SIZE = 8;
    private static final int MAX_MESSAGES = 1024; // UIO_MAXIOV

    /**
     * Stops at the first message that fails, whose error only counts when it is the first of all.
     */
    final int sendmmsg(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer messages = context.getPointerArg(1);
        int vlen = context.getIntArg(2);
        int flags = context.getIntArg(3);
        if (log.isDebugEnabled()) {
            log.debug("sendmmsg sockfd={}, messages={}, vlen={}, flags=0x{}", sockfd, messages, vlen, Integer.toHexString(flags));
        }
        FileIO file = fdMap.get(sockfd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        long size = emulator.getPointerSize();
        int count = Math.min(vlen, MAX_MESSAGES);
        if (file instanceof LimitedFileIO) {
            SendMessagesWaiter waiter = new SendMessagesWaiter(index -> {
                Pointer msg = messages.share(index * MMSG_SIZE * size);
                return createSendWaiter(emulator, (LimitedFileIO) file, getMessageData(emulator, file, msg), flags, msg.getPointer(MSG_NAME * size), msg.getInt(MSG_NAMELEN * size));
            }, (index, sent) -> messages.share(index * MMSG_SIZE * size).setInt(MMSG_LEN * size, sent), count);
            if (!waiter.canDispatch()) {
                return waitFor(emulator, waiter);
            }
            return waiter.getResult() == -UnixEmulator.EAGAIN ? failWithoutWaiting(emulator) : waiter.getResult();
        }
        for (int i = 0; i < count; i++) {
            Pointer msg = messages.share(i * MMSG_SIZE * size);
            int sent = sendmsg(emulator, file, msg, flags);
            if (sent < 0) {
                return i == 0 ? sent : i;
            }
            msg.setInt(MMSG_LEN * size, sent);
        }
        return count;
    }

    private static final int MSG_WAITFORONE = 0x10000;

    /**
     * @param time how long the call may take, or null
     */
    final int recvmmsg(Emulator<?> emulator, Pointer time) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer messages = context.getPointerArg(1);
        int vlen = context.getIntArg(2);
        int flags = context.getIntArg(3);
        TimeSpec timeout = TimeSpec.createTimeSpec(emulator, time);
        if (log.isDebugEnabled()) {
            log.debug("recvmmsg sockfd={}, messages={}, vlen={}, flags=0x{}, timeout={}", sockfd, messages, vlen, Integer.toHexString(flags), timeout == null ? null : timeout.toNanos());
        }
        if (timeout != null && !timeout.isValid()) {
            return -UnixEmulator.EINVAL;
        }
        AndroidFileIO file = fdMap.get(sockfd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        long size = emulator.getPointerSize();
        MessagesWaiter waiter = new MessagesWaiter(file, index -> {
            Pointer msg = messages.share(index * MMSG_SIZE * size);
            int received = recvmsg(emulator, file, msg, flags & ~(SocketIO.MSG_DONTWAIT | MSG_WAITFORONE));
            if (received >= 0) {
                msg.setInt(MMSG_LEN * size, received);
            }
            return received;
        }, vlen);
        if (isNonBlock(emulator, file, flags)) {
            waiter.setDontWait();
        }
        if ((flags & MSG_WAITFORONE) != 0) {
            waiter.setWaitForOne();
        }
        if (timeout != null) {
            waiter.setTimeout(timeout);
        }
        if (!canWait(emulator)) {
            waiter.setBlocksInJava();
        }
        if (!waiter.canDispatch()) {
            return waitFor(emulator, waiter);
        }
        return waiter.getResult() == -UnixEmulator.EAGAIN ? failWithoutWaiting(emulator) : waiter.getResult();
    }

    private static int getCapacity(Emulator<?> emulator, Pointer iov, int iovcnt) {
        long pointerSize = emulator.getPointerSize(); // of iov_base, and of iov_len, whose low word is read
        int capacity = 0;
        for (int i = 0; i < iovcnt; i++) {
            capacity += iov.getInt((i * 2L + 1) * pointerSize);
        }
        return capacity;
    }

    /**
     * What the buffers of an iovec hold, one after the other.
     */
    private static byte[] gather(Emulator<?> emulator, Pointer iov, int iovcnt) {
        long pointerSize = emulator.getPointerSize();
        ByteBuffer buffer = ByteBuffer.allocate(getCapacity(emulator, iov, iovcnt));
        for (int i = 0; i < iovcnt; i++) {
            int iov_len = iov.getInt((i * 2L + 1) * pointerSize);
            if (iov_len > 0) {
                buffer.put(iov.getPointer(i * 2L * pointerSize).getByteArray(0, iov_len));
            }
        }
        return buffer.array();
    }

    /**
     * Makes one read, and fills the buffers of an iovec with it, one after the other.
     */
    private static int scatter(Emulator<?> emulator, Pointer iov, int iovcnt, ToIntFunction<Pointer> read) {
        long pointerSize = emulator.getPointerSize();
        int capacity = getCapacity(emulator, iov, iovcnt);
        com.sun.jna.Memory buffer = new com.sun.jna.Memory(Math.max(capacity, 1));
        int count = read.applyAsInt(buffer);
        int offset = 0;
        for (int i = 0; i < iovcnt && offset < Math.min(count, capacity); i++) {
            int length = Math.min(iov.getInt((i * 2L + 1) * pointerSize), Math.min(count, capacity) - offset);
            iov.getPointer(i * 2L * pointerSize).write(0, buffer.getByteArray(offset, length), 0, length);
            offset += length;
        }
        return count;
    }

    protected final int getsockopt(Emulator<?> emulator, int sockfd, int level, int optname, Pointer optval, Pointer optlen) {
        if (log.isDebugEnabled()) {
            log.debug("getsockopt sockfd={}, level={}, optname={}, optval={}, optlen={}, from={}", sockfd, level, optname, optval, optlen, emulator.getContext().getLRPointer());
        }

        FileIO file = fdMap.get(sockfd);
        if (file == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        return file.getsockopt(level, optname, optval, optlen);
    }

    private static final int CLOCK_REALTIME = 0;
    private static final int CLOCK_MONOTONIC = 1;
    private static final int CLOCK_PROCESS_CPUTIME_ID = 2;
    private static final int CLOCK_THREAD_CPUTIME_ID = 3;
    private static final int CLOCK_MONOTONIC_RAW = 4;
    private static final int CLOCK_REALTIME_COARSE = 5;
    private static final int CLOCK_MONOTONIC_COARSE = 6;
    private static final int CLOCK_BOOTTIME = 7;
    private static final int CLOCK_REALTIME_ALARM = 8; // the same as the one without ALARM, but wakes a device that sleeps
    private static final int CLOCK_BOOTTIME_ALARM = 9;
    private static final int CLOCK_SGI_CYCLE = 10; // Linux no longer has it
    private static final int CLOCK_TAI = 11;

    private final long nanoTime = System.nanoTime();

    private long getClockNanos(Emulator<?> emulator, int clk_id) {
        LongSupplier runClock = getRunClock(emulator, clk_id);
        if (runClock != null) {
            return runClock.getAsLong();
        }
        boolean isTimeOfDay = clk_id == CLOCK_REALTIME || clk_id == CLOCK_REALTIME_COARSE || clk_id == CLOCK_REALTIME_ALARM;
        return isTimeOfDay ? currentTimeMillis() * 1000000L : System.nanoTime() - nanoTime;
    }

    private static final int CPUCLOCK_PERTHREAD_MASK = 4;
    private static final int CPUCLOCK_WHICH_MASK = 3;
    private static final int CLOCKFD = 3;

    /**
     * One of those that go while code of the guest runs: that of the process, or of a thread. A negative one has the id of a
     * process or a thread in it, as those of clock_getcpuclockid and pthread_getcpuclockid.
     *
     * @return null for another clock, or without such a thread
     */
    private LongSupplier getRunClock(Emulator<?> emulator, int clk_id) {
        ThreadDispatcher dispatcher = emulator.getThreadDispatcher();
        Task task = emulator.get(Task.TASK_KEY);
        if (clk_id == CLOCK_PROCESS_CPUTIME_ID) {
            return dispatcher::getRunNanos;
        }
        if (clk_id == CLOCK_THREAD_CPUTIME_ID) {
            return () -> dispatcher.getRunNanos(task);
        }
        if (clk_id >= 0) {
            return null;
        }
        if ((clk_id & CPUCLOCK_WHICH_MASK) == CLOCKFD) {
            throw new UnsupportedOperationException("Clock of a file: clk_id=0x" + Integer.toHexString(clk_id));
        }
        int id = ~(clk_id >> 3);
        if ((clk_id & CPUCLOCK_PERTHREAD_MASK) == 0) {
            return id == 0 || id == emulator.getPid() ? dispatcher::getRunNanos : null;
        }
        Task thread = id == 0 ? task : dispatcher.getTask(id);
        return thread == null ? null : () -> dispatcher.getRunNanos(thread);
    }

    /**
     * @return 0 for a clock that a timer can have, else the error
     */
    private int checkTimerClock(Emulator<?> emulator, int clk_id) {
        if (clk_id < 0) {
            return getRunClock(emulator, clk_id) == null ? -UnixEmulator.EINVAL : 0;
        }
        switch (clk_id) {
            case CLOCK_MONOTONIC_RAW:
            case CLOCK_REALTIME_COARSE:
            case CLOCK_MONOTONIC_COARSE:
                return -UnixEmulator.EOPNOTSUPP;
            case CLOCK_TAI:
                throw new UnsupportedOperationException("Timer of CLOCK_TAI");
            default:
                return clk_id > CLOCK_TAI || clk_id == CLOCK_SGI_CYCLE ? -UnixEmulator.EINVAL : 0;
        }
    }

    protected int clock_gettime(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return clock_gettime(emulator, context.getIntArg(0), context.getPointerArg(1));
    }

    protected final int clock_gettime(Emulator<?> emulator, int clk_id, Pointer tp) {
        if (clk_id < 0 && getRunClock(emulator, clk_id) == null) {
            return -UnixEmulator.EINVAL;
        }
        long offset = getClockNanos(emulator, clk_id);
        long tv_sec = offset / 1000000000L;
        long tv_nsec = offset % 1000000000L;
        if (log.isDebugEnabled()) {
            log.debug("clock_gettime clk_id={}, tp={}, offset={}, tv_sec={}, tv_nsec={}", clk_id, tp, offset, tv_sec, tv_nsec);
        }
        if (clk_id > CLOCK_BOOTTIME_ALARM) {
            if (emulator.is64Bit() && log.isDebugEnabled()) {
                emulator.attach().debug("Unsupported clock_gettime clk_id=" + clk_id);
            }
            throw new UnsupportedOperationException("clk_id=" + clk_id);
        }
        if (emulator.is64Bit()) {
            tp.setLong(0, tv_sec);
            tp.setLong(8, tv_nsec);
        } else {
            tp.setInt(0, (int) tv_sec);
            tp.setInt(4, (int) tv_nsec);
        }
        return 0;
    }

    protected final int mprotect(Emulator<?> emulator, long address, long length, int prot) {
        long pageSize = emulator.getPageSize();
        long alignedAddress = address / pageSize * pageSize;
        long offset = address - alignedAddress;

        long alignedLength = ARM.alignSize(length + offset, pageSize);
        if (log.isDebugEnabled()) {
            log.debug("mprotect address=0x{}, alignedAddress=0x{}, offset={}, length={}, alignedLength={}, prot=0x{}", Long.toHexString(address), Long.toHexString(alignedAddress), offset, length, alignedLength, Integer.toHexString(prot));
        }
        return emulator.getMemory().mprotect(alignedAddress, alignedLength, prot);
    }

    protected int ftruncate(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return ftruncate(emulator, context.getIntArg(0), emulator.is64Bit() ? context.getLongArg(1) : context.getIntArg(1));
    }

    protected final int ftruncate(Emulator<?> emulator, int fd, long length) {
        if (log.isDebugEnabled()) {
            log.debug("ftruncate fd={}, length={}", fd, length);
        }
        FileIO file = fdMap.get(fd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        sharedMappings.writeToFile(emulator, file);
        return file.ftruncate(length);
    }

    /**
     * That of 64-bit code.
     */
    protected int truncate(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        String path = getPath(emulator, IO.AT_FDCWD, context.getPointerArg(0));
        return path == null ? -1 : truncate(emulator, path, context.getLongArg(1));
    }

    protected final int truncate(Emulator<AndroidFileIO> emulator, String path, long length) {
        if (log.isDebugEnabled()) {
            log.debug("truncate path={}, length={}", path, length);
        }
        int fd = open(emulator, path, IOConstants.O_WRONLY);
        if (fd == -1) {
            return -emulator.getMemory().getLastErrno();
        }
        int ret = ftruncate(emulator, fd, length);
        close(emulator, fd);
        return ret;
    }

    protected long lseek(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        long offset = emulator.is64Bit() ? context.getLongArg(1) : context.getIntArg(1);
        int whence = context.getIntArg(2);
        long pos = lseek(fd, offset, whence);
        return emulator.is64Bit() || pos == (int) pos ? pos : -UnixEmulator.EOVERFLOW;
    }

    protected final long lseek(int fd, long offset, int whence) {
        FileIO file = fdMap.get(fd);
        long pos = file == null ? -UnixEmulator.EBADF : file.lseek(offset, whence);
        if (log.isDebugEnabled()) {
            log.debug("lseek fd={}, offset={}, whence={}, pos={}", fd, offset, whence, pos);
        }
        return pos;
    }

    protected int close(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        if (log.isDebugEnabled()) {
            log.debug("close fd={}", fd);
        }

        return close(emulator, fd);
    }

    protected int uname(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer buf = context.getPointerArg(0);
        if (log.isDebugEnabled()) {
            log.debug("uname buf={}", buf);
        }

        final int SYS_NMLN = 65;

        Pointer sysName = buf.share(0);
        sysName.setString(0, "Linux"); /* Operating system name (e.g., "Linux") */

        Pointer nodeName = sysName.share(SYS_NMLN);
        nodeName.setString(0, "localhost"); /* Name within "some implementation-defined network" */

        Pointer release = nodeName.share(SYS_NMLN);
        release.setString(0, "1.0.0-unidbg"); /* Operating system release (e.g., "2.6.28") */

        Pointer version = release.share(SYS_NMLN);
        version.setString(0, "#1 SMP PREEMPT Thu Apr 19 14:36:58 CST 2018"); /* Operating system version */

        Pointer machine = version.share(SYS_NMLN);
        machine.setString(0, emulator.is64Bit() ? "armv8l" : "armv7l"); /* Hardware identifier */

        Pointer domainName = machine.share(SYS_NMLN);
        domainName.setString(0, "localdomain"); /* NIS or YP domain name */

        return 0;
    }

    protected int gettimeofday(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer tv = context.getPointerArg(0);
        Pointer tz = context.getPointerArg(1);
        return gettimeofday(emulator, tv, tz);
    }
}
