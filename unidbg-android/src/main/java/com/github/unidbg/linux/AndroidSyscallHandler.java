package com.github.unidbg.linux;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.StopEmulatorException;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.file.AbstractFileIO;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.FileSystem;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.FileEvents;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.file.linux.LinuxFileSystem;
import com.github.unidbg.file.linux.StatStructure;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.file.Ancillary;
import com.github.unidbg.linux.file.ByteArrayFileIO;
import com.github.unidbg.linux.file.DirectoryFileIO;
import com.github.unidbg.linux.file.DriverFileIO;
import com.github.unidbg.linux.file.EpollFD;
import com.github.unidbg.linux.file.EventFD;
import com.github.unidbg.linux.file.FifoFileIO;
import com.github.unidbg.linux.file.LocalAndroidUdpSocket;
import com.github.unidbg.linux.file.LinkFileIO;
import com.github.unidbg.linux.file.LocalSocket;
import com.github.unidbg.linux.file.LocalSocketIO;
import com.github.unidbg.linux.file.MemoryFileIO;
import com.github.unidbg.linux.file.NetLinkSocket;
import com.github.unidbg.linux.file.NetworkIF;
import com.github.unidbg.linux.file.PipeBuffer;
import com.github.unidbg.linux.file.PipedFileIO;
import com.github.unidbg.linux.file.ReceiveAllWaiter;
import com.github.unidbg.linux.file.SignalFD;
import com.github.unidbg.linux.file.SimpleFileIO;
import com.github.unidbg.linux.file.SocketIO;
import com.github.unidbg.linux.file.SocketNames;
import com.github.unidbg.linux.file.TcpSocket;
import com.github.unidbg.linux.file.TimerFD;
import com.github.unidbg.linux.file.UdpSocket;
import com.github.unidbg.linux.signal.RtSigAction32;
import com.github.unidbg.linux.signal.SigAction;
import com.github.unidbg.linux.signal.SignalEvent;
import com.github.unidbg.linux.signal.SignalFunction;
import com.github.unidbg.linux.signal.SignalInfo;
import com.github.unidbg.linux.signal.SignalTimer;
import com.github.unidbg.linux.signal.SignalTimers;
import com.github.unidbg.linux.signal.Signals;
import com.github.unidbg.linux.syscall.Credentials;
import com.github.unidbg.linux.syscall.MemoryCalls;
import com.github.unidbg.linux.syscall.ProcessOptions;
import com.github.unidbg.linux.syscall.ResourceLimits;
import com.github.unidbg.linux.syscall.ResourceUsage;
import com.github.unidbg.linux.syscall.Scheduling;
import com.github.unidbg.linux.syscall.SyscallFilters;
import com.github.unidbg.linux.struct.MessageHeader;
import com.github.unidbg.linux.struct.Stat32;
import com.github.unidbg.linux.struct.Stat64;
import com.github.unidbg.linux.struct.StatFS32;
import com.github.unidbg.linux.struct.StatFS64;
import com.github.unidbg.linux.struct.StatFS;
import com.github.unidbg.linux.struct.SysInfo32;
import com.github.unidbg.linux.struct.SysInfo64;
import com.github.unidbg.linux.thread.BaklavaThread;
import com.github.unidbg.linux.thread.AndroidThread;
import com.github.unidbg.linux.thread.ClonedThread;
import com.github.unidbg.linux.thread.KitKatThread;
import com.github.unidbg.linux.thread.MarshmallowThread;
import com.github.unidbg.linux.thread.MessagesWaiter;
import com.github.unidbg.linux.thread.NanoSleepWaiter;
import com.github.unidbg.linux.thread.SendMessagesWaiter;
import com.github.unidbg.linux.thread.SignalWaiter;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.signal.SigSet;
import com.github.unidbg.signal.SignalOps;
import com.github.unidbg.signal.UnixSigSet;
import com.github.unidbg.spi.SyscallHandler;
import com.github.unidbg.thread.ForkedTask;
import com.github.unidbg.thread.GuestProcess;
import com.github.unidbg.thread.GuestProcesses;
import com.github.unidbg.thread.MainTask;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadContextSwitchException;
import com.github.unidbg.thread.ThreadDispatcher;
import com.github.unidbg.thread.ThreadTask;
import com.github.unidbg.unix.MappedMemory;
import com.github.unidbg.unix.BlockingSyscallHandler;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.SharedMappings;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.LimitedFileIO;
import com.github.unidbg.unix.file.StreamSocket;
import com.github.unidbg.unix.struct.TimeSpec;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.ProcessIds;
import com.github.unidbg.unix.syscall.SyscallNames;
import com.github.unidbg.unix.thread.WriteWaiter;
import com.github.unidbg.unix.thread.MaskedPollWaiter;
import com.github.unidbg.unix.thread.PollWaiter;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import java.util.function.Predicate;
import java.util.stream.IntStream;
import java.util.HashSet;
import java.util.Set;
import net.dongliu.apk.parser.utils.Pair;
import org.apache.commons.io.IOUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.ArmConst;
import unicorn.UnicornConst;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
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
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.IntConsumer;
import java.util.function.IntSupplier;
import java.util.function.IntUnaryOperator;
import java.util.function.LongSupplier;

public abstract class AndroidSyscallHandler extends BlockingSyscallHandler<AndroidFileIO> implements SyscallHandler<AndroidFileIO> {

    private static final Logger log = LoggerFactory.getLogger(AndroidSyscallHandler.class);

    private static final int CLONE_VM = 0x100;
    private static final int CLONE_FS = 0x200;
    private static final int CLONE_FILES = 0x400;
    private static final int CLONE_SIGHAND = 0x800;
    private static final int CLONE_VFORK = 0x4000;
    private static final int CLONE_THREAD = 0x10000;
    private static final int CLONE_SETTLS = 0x80000;
    private static final int CLONE_PARENT_SETTID = 0x100000;
    private static final int CLONE_CHILD_CLEARTID = 0x200000;
    private static final int CLONE_CHILD_SETTID = 0x1000000;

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

    private static final int MREMAP_MAYMOVE = 1;
    private static final int MREMAP_FIXED = 2;
    private static final int MREMAP_DONTUNMAP = 4; // the memory moves, and the range is mapped as before, without it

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
        final int pageSize = emulator.getPageSize();
        final int oldSize = (int) ARM.alignSize(old_size, pageSize), newSize = (int) ARM.alignSize(new_size, pageSize);
        boolean fixed = (flags & MREMAP_FIXED) != 0;
        boolean mayMove = (flags & MREMAP_MAYMOVE) != 0;
        boolean keep = (flags & MREMAP_DONTUNMAP) != 0;
        int knownFlags = MREMAP_FIXED | MREMAP_MAYMOVE | (isKernelBefore((AndroidEmulator) emulator, 5, 7) ? 0 : MREMAP_DONTUNMAP);
        if ((flags & ~knownFlags) != 0 || (fixed || keep) && !mayMove || keep && old_size != new_size || old_address.peer % pageSize != 0 || old_size == 0 || new_size == 0) {
            return -UnixEmulator.EINVAL;
        }
        if (fixed && (new_address.peer % pageSize != 0 || new_address.peer < old_address.peer + oldSize && old_address.peer < new_address.peer + newSize)) {
            return -UnixEmulator.EINVAL;
        }
        MemoryMap map = MappedMemory.find(emulator, old_address.peer);
        if (map == null) {
            log.warn("mremap of memory that is not mapped, or of the stack or the heap of brk, fails with EFAULT: old_address={}, old_size=0x{}, LR={}",
                    old_address, Integer.toHexString(old_size), emulator.getContext().getLRPointer());
            return -UnixEmulator.EFAULT;
        }
        if (mremapSpansProtections(emulator, old_address.peer, oldSize)) {
            return -UnixEmulator.EFAULT;
        }
        if (keep && !map.anonymous) {
            log.warn("mremap MREMAP_DONTUNMAP of memory that is not private and anonymous fails with EINVAL, as on Linux before 5.13: old_address={}, old_size=0x{}, LR={}, mapping: {}",
                    old_address, Integer.toHexString(old_size), emulator.getContext().getLRPointer(), map);
            return -UnixEmulator.EINVAL;
        }
        Memory memory = emulator.getMemory();
        if (!fixed && !keep) {
            if (newSize <= oldSize) {
                if (newSize < oldSize) {
                    memory.munmap(old_address.peer + newSize, oldSize - newSize);
                }
                return old_address.peer;
            }
            if (growMapping(emulator, map, old_address.peer, oldSize, newSize)) {
                return old_address.peer;
            }
            if (!mayMove) {
                return -UnixEmulator.ENOMEM;
            }
        }
        long address = memory.mmap2(fixed ? new_address.peer : 0, newSize, map.prot, AndroidElfLoader.MAP_ANONYMOUS | (fixed ? AndroidElfLoader.MAP_FIXED : 0), 0, 0);
        UnidbgPointer moved = Objects.requireNonNull(UnidbgPointer.pointer(emulator, address));
        forEachUsed(old_address, Math.min(oldSize, newSize), (offset, data) -> {
            moved.write(offset, data, 0, data.length);
            if (keep) {
                old_address.write(offset, UNUSED, 0, data.length);
            }
        });
        SharedMappings.Moved shared = getSharedMappings().move(old_address.peer, old_address.peer + oldSize);
        if (!keep) {
            memory.munmap(old_address.peer, oldSize);
        }
        ((AndroidElfLoader) memory).moveMap(map.part(old_address.peer, newSize, map.prot), address);
        if (shared != null) {
            shared.to(address, newSize, map.prot);
        }
        return address;
    }

    private static final byte[] UNUSED = new byte[0x10000];

    /**
     * Goes over the pieces of memory that have more than zeros. The guest has never used most of a large mapping, which takes no
     * memory of the host until something writes to it, zeros as well.
     *
     * @param piece gets the offset and the content
     */
    private static void forEachUsed(UnidbgPointer memory, long size, BiConsumer<Long, byte[]> piece) {
        for (long offset = 0; offset < size; offset += UNUSED.length) {
            byte[] data = memory.getByteArray(offset, (int) Math.min(size - offset, UNUSED.length));
            if (!Arrays.equals(data, data.length == UNUSED.length ? UNUSED : new byte[data.length])) {
                piece.accept(offset, data);
            }
        }
    }

    /**
     * Makes a mapping longer where it is, when nothing is behind it. Of a file the rest would have to be read, which only a mapping
     * that moves does.
     */
    private boolean growMapping(Emulator<?> emulator, MemoryMap map, long address, int oldSize, int newSize) {
        for (long page = address + oldSize; page < address + newSize; page += emulator.getPageSize()) {
            if (MappedMemory.isMapped(emulator, page, 1)) {
                return false;
            }
        }
        if (map.file != null) {
            return false;
        }
        AndroidElfLoader loader = (AndroidElfLoader) emulator.getMemory();
        loader.mmap2(address + oldSize, newSize - oldSize, map.prot, AndroidElfLoader.MAP_ANONYMOUS | AndroidElfLoader.MAP_FIXED, 0, 0);
        loader.moveMap(map.part(address + oldSize, newSize - oldSize, map.prot), address + oldSize);
        return true;
    }

    /**
     * What sched_setaffinity gave, a bit for each CPU, 0 before it.
     */
    private long cpuMask;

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
        long cpus = getCpuMask();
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
    final long getPossibleCpus() {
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
     * @param call  which made the file, for the log
     * @param flags with O_CLOEXEC, whose value those of the other calls have too
     */
    final int openFile(Emulator<?> emulator, AndroidFileIO file, String call, int flags) {
        int fd = addFileIO(file);
        setCloseOnExec(fd, isCloseOnExecFlag(flags));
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
            return openFile(emulator, new SignalFD(emulator, () -> getSignals(emulator), mask, flags), "signalfd(0x" + Long.toHexString(mask) + ")", flags);
        }
        AndroidFileIO file = fdMap.get(fd);
        if (!(file instanceof SignalFD)) {
            return file == null ? -UnixEmulator.EBADF : -UnixEmulator.EINVAL;
        }
        ((SignalFD) file).setMask(mask);
        return fd;
    }

    final FileWatches watches = new FileWatches(this, fdMap);
    private final Credentials credentials = new Credentials(this::isThread);
    private final ProcessOptions processOptions = new ProcessOptions(credentials, emulator -> getSignals(emulator).getThreads());
    /**
     * An app is a child of zygote and in its group, and both are in the session of init. Zygote starts early, so its number is
     * a low one, for which this is an example.
     */
    private final ProcessIds processIds = ProcessIds.createMember(677, 677, 0);
    private final Scheduling scheduling = new Scheduling(this::isThread, credentials);
    private final ResourceLimits limits = new ResourceLimits(credentials, this::getSdk);
    private final ProcessFiles processFiles = new ProcessFiles(this, credentials, processOptions, limits);

    {
        credentials.addTo(syscalls);
        processIds.addTo(syscalls);
        scheduling.addTo(syscalls);
        processOptions.addTo(syscalls);
        limits.addTo(syscalls);
        new ResourceUsage(this::getUptimeNanos, emulator -> processFiles.getResidentKilobytes((AndroidEmulator) emulator)).addTo(syscalls);
        MemoryCalls.addTo(syscalls, getSharedMappings());
        new FileCalls(this, fdMap).addTo(syscalls);
        syscalls.put("flock", (emulator, arguments) -> getLocks((AndroidEmulator) emulator).flock(fdMap.get(arguments.getInt(0)), arguments.getInt(1)));
        new ExtendedAttributes(this).addTo(syscalls, fdMap);
        watches.addTo(syscalls);
        syscalls.put("clock_getres", this::clock_getres);
        syscalls.put("epoll_pwait2", this::epoll_pwait2);
        syscalls.put("tkill", (emulator, arguments) -> tkill(emulator, arguments.getInt(0), arguments.getInt(1)));
        syscalls.put("rt_tgsigqueueinfo", this::rt_tgsigqueueinfo);
    }

    /**
     * Those that the guest set up with seccomp.
     */
    final SyscallFilters getFilters() {
        return processOptions.getFilters();
    }

    private static final SyscallNames ARM_NAMES = new SyscallNames("/android/syscalls.txt", 1);
    private static final SyscallNames ARM64_NAMES = new SyscallNames("/android/syscalls.txt", 2);

    @Override
    protected final String getSyscallName(Emulator<?> emulator, int NR) {
        return (emulator.is64Bit() ? ARM64_NAMES : ARM_NAMES).get(NR);
    }

    @Override
    protected final void returnResult(Emulator<?> emulator, int NR, long result) {
        emulator.getBackend().reg_write(emulator.is32Bit() ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0, result);
    }

    /**
     * The user that the process is.
     */
    public final Credentials getCredentials() {
        return credentials;
    }

    /**
     * As its zygote does, umask in the program that starts that, init.
     */
    private static final int APP_MASK = 077;

    /**
     * Makes the process that of a user, root at first. From 10000 on that is an app: it has the groups that zygote gives it,
     * no capabilities, the signals blocked that the VM waits for in a thread of its own, and since Android 8 a filter for its
     * system calls, which here lets all of them pass. What the process makes belongs to the user, and so does what is in the
     * directories of apps, such as <code>/data/data</code>.
     * <p>To call before anything runs, but after {@link com.github.unidbg.memory.Memory#setLibraryResolver}.
     */
    public final void setUser(Emulator<?> emulator, int uid) {
        credentials.setUser(uid, getSdk());
        if (Credentials.isApp(uid)) {
            processOptions.setApp(emulator, getSdk());
            emulator.getThreadDispatcher().setSigMaskSet(new UnixSigSet(Signals.BLOCKED_IN_APP));
            setMask(APP_MASK);
        }
    }

    /**
     * What is in /proc about the process.
     */
    public final ProcessFiles getProcessFiles() {
        return processFiles;
    }

    /**
     * @return how many descriptors the table of the kernel has room for: at first one for each bit of a long, then a power of
     * two whose pointers take at least 1 KB
     */
    final int getDescriptorTableSize(Emulator<?> emulator) {
        int last = fdMap.keySet().stream().mapToInt(Integer::intValue).max().orElse(0);
        int bits = "armv7l".equals(getMachine(emulator)) ? 32 : 64;
        return last < bits ? bits : Math.max(1024 * 8 / bits, Integer.highestOneBit(last) << 1);
    }

    /**
     * @return a bit for each CPU that the threads may run on
     */
    final long getCpuMask() {
        return cpuMask == 0 ? getPossibleCpus() : cpuMask;
    }

    public final ProcessIds getProcessIds() {
        return processIds;
    }

    public final Scheduling getScheduling() {
        return scheduling;
    }

    protected int sched_setscheduler(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int pid = context.getIntArg(0);
        int policy = context.getIntArg(1);
        Pointer param = context.getPointerArg(2);
        if (log.isDebugEnabled()) {
            log.debug("sched_setscheduler pid={}, policy={}, param={}", pid, policy, param);
        }
        return scheduling.setScheduler(emulator, pid, policy, param);
    }

    protected int sched_getscheduler(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int pid = context.getIntArg(0);
        if (log.isDebugEnabled()) {
            log.debug("sched_getscheduler pid={}", pid);
        }
        return scheduling.getScheduler(emulator, pid);
    }

    protected int sched_getparam(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int pid = context.getIntArg(0);
        Pointer param = context.getPointerArg(1);
        if (log.isDebugEnabled()) {
            log.debug("sched_getparam pid={}, param={}", pid, param);
        }
        return scheduling.getParameter(emulator, pid, param);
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

    protected int getpriority(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int which = context.getIntArg(0);
        int who = context.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("getpriority which={}, who={}", which, who);
        }
        return scheduling.getPriority(emulator, which, who);
    }

    protected int setpriority(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int which = context.getIntArg(0);
        int who = context.getIntArg(1);
        int prio = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("setpriority which={}, who={}, prio={}", which, who, prio);
        }
        return scheduling.setPriority(emulator, which, who, prio);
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
        long old = getSignals(emulator).getMask(task);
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
        return handleSignal(getSignals(emulator).setMask(getSignals(emulator).getThread(task.getId()), mask));
    }

    /**
     * Sends a SIGPIPE to the thread that writes to what nobody reads any more.
     *
     * @return whether a handler is to run
     */
    @Override
    protected final boolean raisePipeSignal(Emulator<?> emulator, Task thread) {
        Signals signals = getSignals(emulator);
        return signals.send(signals.getThread(thread.getId()), signals.createInfo(Signals.SIGPIPE, Signals.SI_USER));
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

    private final Futexes futexes = new Futexes(this);

    protected int futex(Emulator<?> emulator) {
        return futexes.call(emulator);
    }

    /**
     * @return what the clock says that a call which waits goes by, in nanoseconds
     */
    final long getWaitClock(Emulator<?> emulator, boolean timeOfDay) {
        return getClockNanos(emulator, timeOfDay ? CLOCK_REALTIME : CLOCK_MONOTONIC);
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
        if (waitMillis > 0 || emulator.getThreadDispatcher().getTaskCount() > 1 || signals.getTimers().isRunning()) { // else none can come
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
        return sendToProcess(emulator, tgid, sig, readSignalInfo(info, sig));
    }

    private static SignalInfo readSignalInfo(Pointer info, int sig) {
        byte[] data = info.getByteArray(0, Signals.SIGINFO_SIZE);
        ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).putInt(sig); // si_signo
        return new SignalInfo(data);
    }

    /**
     * Sends a signal to a process.
     *
     * @param pid 0 for the group of the current one, -1 for all but that one, and less for a group
     */
    private int sendToProcess(Emulator<?> emulator, int pid, int sig, SignalInfo info) {
        if (sig < 0 || sig > 64) {
            return -UnixEmulator.EINVAL;
        }
        return sendToProcesses(emulator, processIds, pid, false, sig == 0 ? null : () -> getSignals(emulator).sendToProcess(info));
    }

    private static GuestProcesses getProcesses(Emulator<?> emulator) {
        return emulator.getThreadDispatcher().getProcesses();
    }

    protected int setitimer(Emulator<?> emulator) {
        return getSignals(emulator).getTimers().getIntervalTimers().set(emulator, new Arguments(emulator));
    }

    protected int getitimer(Emulator<?> emulator) {
        return getSignals(emulator).getTimers().getIntervalTimers().get(emulator, new Arguments(emulator));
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
     * @param tid 0 for the main thread
     */
    private boolean isThread(Emulator<?> emulator, int tid) {
        return emulator.getThreadDispatcher().getTask(tid) != null;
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
            expireTimers();
        }
    }

    @Override
    public long getNextSignalNanos() {
        return signals == null ? -1 : signals.getTimers().getNextNanos();
    }

    /**
     * @return whether a signal was sent
     */
    private boolean expireTimers() {
        return signals != null && signals.getTimers().expire();
    }

    /**
     * Sends the signals of the timers that have expired, after a system call, whose result the guest has. The threads
     * that get one run first.
     */
    private void handleTimers(Emulator<?> emulator) {
        if (expireTimers()) {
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
        return waitWithMask(emulator, new MaskedPollWaiter(signals, signals.getThread(getCurrentThreadId(emulator)), ready, call, waitMillis), mask);
    }

    @Override
    protected FileResult<AndroidFileIO> createFdDir(int oflags, String pathname) {
        List<DirectoryFileIO.DirectoryEntry> list = new ArrayList<>();
        for (Map.Entry<Integer, AndroidFileIO> entry : fdMap.entrySet()) {
            list.add(new DirectoryFileIO.DirectoryEntry(DirectoryFileIO.DirentType.DT_LNK, entry.getKey().toString()));
        }
        return FileResult.success(new DirectoryFileIO(oflags, pathname, list.toArray(new DirectoryFileIO.DirectoryEntry[0])));
    }

    /**
     * @return the ids of the threads of the current process, that of the main thread first
     */
    public static IntStream getThreadIds(Emulator<?> emulator) {
        return IntStream.concat(IntStream.of(emulator.getPid()), emulator.getThreadDispatcher().getTaskList().stream().filter(task -> !task.isFinish()).mapToInt(Task::getId)).distinct();
    }

    @Override
    protected FileResult<AndroidFileIO> createTaskDir(Emulator<AndroidFileIO> emulator, int oflags, String pathname) {
        return FileResult.success(new DirectoryFileIO(oflags, pathname, getThreadIds(emulator)
                .mapToObj(tid -> new DirectoryFileIO.DirectoryEntry(false, Integer.toString(tid))).toArray(DirectoryFileIO.DirectoryEntry[]::new)));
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
            int readfd = getMinFd();
            int writefd = getFreeFd(readfd + 1);
            Pair<AndroidFileIO, AndroidFileIO> pair = getPipePair(emulator, writefd);
            setNonBlock(emulator, pair.getLeft(), flags);
            setNonBlock(emulator, pair.getRight(), flags);
            this.fdMap.put(writefd, pair.getLeft());
            this.fdMap.put(readfd, pair.getRight());
            setCloseOnExec(writefd, isCloseOnExecFlag(flags));
            setCloseOnExec(readfd, isCloseOnExecFlag(flags));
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
        AndroidFileIO writeIO = new PipedFileIO(IOConstants.O_WRONLY, buffer);
        AndroidFileIO readIO = new PipedFileIO(IOConstants.O_RDONLY, buffer);
        writeIO.onOpen(emulator);
        readIO.onOpen(emulator);
        log.info("Return default pipe pair.");
        return new Pair<>(writeIO, readIO);
    }

    private static final int AT_SYMLINK_NOFOLLOW = 0x100;
    private static final int AT_REMOVEDIR = 0x200;
    private static final int AT_NO_AUTOMOUNT = 0x800;
    private static final int AT_EMPTY_PATH = 0x1000;

    /**
     * @param dirfd where a path begins that is not absolute, AT_FDCWD or the descriptor of a directory
     * @return the path, or null with errno set
     */
    protected final String getPath(Emulator<AndroidFileIO> emulator, int dirfd, Pointer pathname) {
        return getPath(emulator, dirfd, IO.AT_FDCWD, pathname);
    }

    @Override
    protected final boolean isDirectory(AndroidFileIO file) {
        return file instanceof DirectoryFileIO;
    }

    protected int chdir(Emulator<AndroidFileIO> emulator) {
        String path = getPath(emulator, IO.AT_FDCWD, emulator.getContext().getPointerArg(0));
        return path == null ? -1 : chdir(emulator, lookup(emulator, path));
    }

    protected int fchdir(Emulator<AndroidFileIO> emulator) {
        AndroidFileIO file = fdMap.get(emulator.getContext().getIntArg(0));
        return file == null ? -UnixEmulator.EBADF : chdir(emulator, FileResult.success(file));
    }

    /**
     * @return how long the path is, with the zero at its end: the C library returns the buffer
     */
    protected int getcwd(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        UnidbgPointer buf = context.getPointerArg(0);
        int size = context.getIntArg(1);
        String path = getWorkPath(emulator);
        log.debug("getcwd buf={}, size={}, path={}", buf, size, path);
        if (workDir != null && workDir.isDeleted(emulator)) {
            return -UnixEmulator.ENOENT;
        }
        byte[] data = (path + '\0').getBytes(StandardCharsets.UTF_8);
        if (data.length > size) {
            return -UnixEmulator.ERANGE;
        }
        if (buf == null) {
            return -UnixEmulator.EFAULT;
        }
        buf.write(data);
        return data.length;
    }

    protected int symlinkat(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        return symlink(emulator, context.getPointerArg(0), getPath(emulator, context.getIntArg(1), context.getPointerArg(2)));
    }

    /**
     * @param path of the link, null with errno set
     */
    final int symlink(Emulator<AndroidFileIO> emulator, Pointer target, String path) {
        if (target == null) {
            return -UnixEmulator.EFAULT;
        }
        return path == null ? -1 : logResult("symlink target=" + target.getString(0) + ", path=" + path, emulator.getFileSystem().symlink(target.getString(0), path));
    }

    private static final int AT_SYMLINK_FOLLOW = 0x400;

    protected int linkat(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        String path = getPath(emulator, context.getIntArg(0), context.getPointerArg(1));
        String newPath = getPath(emulator, context.getIntArg(2), context.getPointerArg(3));
        int flags = emulator.is64Bit() ? context.getIntArg(4) : context.getIntByReg(ArmConst.UC_ARM_REG_R4);
        if ((flags & ~AT_SYMLINK_FOLLOW) != 0) {
            return -UnixEmulator.EINVAL;
        }
        if (path == null || newPath == null) {
            return -1;
        }
        AndroidFileIO opened = flags == 0 ? null : fdMap.get(parseProcFd(path, emulator.getPid()));
        return link(emulator, opened == null ? path : emulator.getFileSystem().getPath(opened), newPath, flags != 0);
    }

    final int link(Emulator<AndroidFileIO> emulator, String path, String newPath, boolean follow) {
        return logResult("link path=" + path + ", newPath=" + newPath + ", follow=" + follow, emulator.getFileSystem().link(path, newPath, follow));
    }

    private static int logResult(String call, int ret) {
        if (ret == 0) {
            log.debug("{}", call);
        } else {
            log.info("{}, ret={}", call, ret);
        }
        return ret;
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
            watches.post(file, FileEvents.IN_ATTRIB);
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
        if ((flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0) {
            return -UnixEmulator.EINVAL;
        }
        String path = getPath(emulator, dirfd, pathname);
        return path == null ? -1 : chown(emulator, path, owner, group, (flags & AT_SYMLINK_NOFOLLOW) == 0);
    }

    final int chown(Emulator<AndroidFileIO> emulator, String path, int owner, int group, boolean follow) {
        if (log.isDebugEnabled()) {
            log.debug("chown path={}, owner={}, group={}, follow={}", path, owner, group, follow);
        }
        FileResult<AndroidFileIO> result = lookup(emulator, path, follow);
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
        if (inode != null && !inode.canChangeOwner(credentials, owner, group)) {
            return -UnixEmulator.EPERM;
        }
        if (inode != null) {
            inode.setOwner(owner, group);
            watches.post(file, FileEvents.IN_ATTRIB);
        }
        return 0;
    }

    protected int readlinkat(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int dirfd = context.getIntArg(0);
        if (fdMap.get(dirfd) instanceof LinkFileIO && context.getPointerArg(1).getString(0).isEmpty()) { // open with O_PATH
            return readlink(emulator, emulator.getFileSystem().getPath(fdMap.get(dirfd)), context.getPointerArg(2), context.getIntArg(3));
        }
        String path = getPath(emulator, dirfd, context.getPointerArg(1));
        return path == null ? -1 : readlink(emulator, path, context.getPointerArg(2), context.getIntArg(3));
    }

    /**
     * Gives the target without a zero at the end, as much of it as fits.
     */
    protected int readlink(Emulator<?> emulator, String path, Pointer buf, int bufSize) {
        if (log.isDebugEnabled()) {
            log.debug("readlink path={}, buf={}, bufSize={}", path, buf, bufSize);
        }
        if (bufSize <= 0) {
            return -UnixEmulator.EINVAL;
        }
        AndroidEmulator android = (AndroidEmulator) emulator;
        String target = readlink(android, path);
        if (target == null) {
            FileResult<AndroidFileIO> result = lookup(android, path);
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
    private String readlink(Emulator<AndroidFileIO> emulator, String path) {
        GuestProcess other = findOtherProcess(emulator, path);
        if (other != null) {
            return getProcesses(emulator).ask(other, () -> readlink(emulator, path));
        }
        int fd = parseProcFd(path, emulator.getPid());
        if (fd >= 0) {
            AndroidFileIO file = fdMap.get(fd);
            return file == null ? null : file.getDescriptorPath(emulator);
        }
        String target = readSystemLink(emulator, path);
        return target == null ? emulator.getFileSystem().readLink(path) : target;
    }

    /**
     * Of the process, but for those of its descriptors, and the one to the linker of Android 16.
     */
    @Override
    protected final String readSystemLink(Emulator<AndroidFileIO> emulator, String path) {
        if (SystemProgram.LINKER_LINK.equals(path) && getSdk() == BionicLinker.SDK) {
            return SystemProgram.LINKER_FILE;
        }
        String process = "/proc/" + emulator.getPid() + "/";
        String name = path.startsWith("/proc/self/") ? path.substring("/proc/self/".length()) : path.startsWith(process) ? path.substring(process.length()) : "";
        switch (name) {
            case "exe":
                return ((AndroidElfLoader) emulator.getMemory()).getExecutable();
            case "cwd":
                return workDir == null ? "/" : workDir.getDescriptorPath(emulator);
            case "root":
                return "/";
            default:
                return null;
        }
    }

    @Override
    protected final String followSystemLinks(Emulator<AndroidFileIO> emulator, String path) {
        final String processes = "/proc/";
        if (!path.startsWith(processes)) {
            return path;
        }
        for (int end = path.indexOf('/', processes.length()); end != -1; end = path.indexOf('/', end + 1)) {
            String link = path.substring(0, end);
            AndroidFileIO file = fdMap.get(parseProcFd(link, emulator.getPid()));
            String target = file == null ? readSystemLink(emulator, link) : file.getDescriptorPath(emulator);
            if (target != null && target.startsWith("/")) {
                return target + path.substring(end);
            }
        }
        return path;
    }

    /**
     * @return null when the file cannot be read, such as a directory
     */
    final byte[] readContent(Emulator<?> emulator, AndroidFileIO file) {
        ByteArrayOutputStream content = new ByteArrayOutputStream();
        com.sun.jna.Memory buffer = new com.sun.jna.Memory(0x100000);
        int read;
        while ((read = pread(emulator, file, buffer, (int) buffer.size(), content.size())) > 0) {
            content.write(buffer.getByteArray(0, read), 0, read);
        }
        return read < 0 ? null : content.toByteArray();
    }

    /**
     * @return what is in a file of the guest, null when it cannot be read
     */
    public final byte[] readFile(AndroidEmulator emulator, String path) {
        FileResult<AndroidFileIO> result = lookup(emulator, path);
        return result.isSuccess() ? readContent(emulator, result.io) : null;
    }

    /**
     * Makes a file of the guest, or replaces what is in it.
     *
     * @param mode its permission bits
     * @return 0 or the negative errno
     */
    public final int writeFile(AndroidEmulator emulator, String path, byte[] data, int mode) {
        int fd = open(emulator, path, IOConstants.O_WRONLY | IOConstants.O_CREAT | IOConstants.O_TRUNC, mode);
        if (fd < 0) {
            return fd;
        }
        AndroidFileIO file = fdMap.get(fd);
        file.write(data);
        file.getInode(emulator).setMode(mode); // whatever the mask of the process is
        return close(emulator, fd);
    }

    /**
     * For code in Java that has the descriptor.
     *
     * @return how many bytes there were, or the negative errno
     */
    final int read(AndroidEmulator emulator, int fd, byte[] data, int offset, int count) {
        com.sun.jna.Memory buffer = new com.sun.jna.Memory(count);
        int read = read(emulator, fdMap.get(fd), buffer, count);
        if (read > 0) {
            buffer.read(0, data, offset, read);
        }
        return read;
    }

    final int write(AndroidEmulator emulator, int fd, byte[] data) {
        return write(emulator, fdMap.get(fd), data);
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
            ret = emulator.getFileSystem().mkdir(path, applyMask(mode & 07777));
        }
        if (ret == 0) {
            log.debug("mkdir path={}, mode=0{}", path, Integer.toOctalString(mode));
        } else {
            log.info("mkdir path={}, mode=0{}, ret={}", path, Integer.toOctalString(mode), ret);
        }
        return ret;
    }

    protected int sigaltstack(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer ss = context.getPointerArg(0);
        Pointer old_ss = context.getPointerArg(1);
        if (log.isDebugEnabled()) {
            log.debug("sigaltstack ss={}, old_ss={}", ss, old_ss);
        }
        Signals signals = getSignals(emulator);
        return signals.changeAlternateStack(signals.getThread(getCurrentThreadId(emulator)), ss, old_ss);
    }

    private static final int RENAME_NOREPLACE = 1;

    protected int renameat2(Emulator<AndroidFileIO> emulator, int flags) {
        RegisterContext context = emulator.getContext();
        if ((flags & ~RENAME_NOREPLACE) != 0) {
            log.warn("renameat2 fails with EINVAL for flags that the file system does not have: flags=0x{}, LR={}", Integer.toHexString(flags), context.getLRPointer());
            return -UnixEmulator.EINVAL;
        }
        String newPath = getPath(emulator, context.getIntArg(2), context.getPointerArg(3));
        if (flags != 0 && newPath != null && lookup(emulator, newPath, false).isSuccess()) {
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

    protected void exit(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int status = context.getIntArg(0);
        Task task = emulator.get(Task.TASK_KEY);
        if (task instanceof ThreadTask) {
            ThreadTask threadTask = (ThreadTask) task;
            threadTask.setExitStatus(status);
            throw new ThreadContextSwitchException().setReturnValue(0);
        }
        if (task instanceof ForkedTask) {
            ((ForkedTask) task).setExitStatus(status);
            throw new ThreadContextSwitchException().setReturnValue(0);
        }
        getSignals(emulator).getTimers().clear();
        System.out.println("exit status=" + status);
        if (LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
            emulator.attach().debug("exit status=" + status);
        }
        emulator.getBackend().emu_stop();
    }

    private Signals signals;

    @Override
    protected final Signals getSignals(Emulator<?> emulator) {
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
        return sigaction(emulator, signum, SigAction.create(emulator, act), SigAction.create(emulator, oldact));
    }

    /**
     * @param action    null to ask only
     * @param oldAction null when nobody asks for it
     */
    private int sigaction(Emulator<?> emulator, int signum, SigAction action, SigAction oldAction) {
        if (log.isDebugEnabled()) {
            log.debug("sigaction signum={}, action={}, oldAction={}", signum, action, oldAction);
        }
        if (signum < 1 || signum > 64 || action != null && (signum == Signals.SIGKILL || signum == Signals.SIGSTOP)) {
            return -UnixEmulator.EINVAL;
        }
        SigAction lastAction = getSignals(emulator).getAction(signum);
        if (action != null) {
            getSignals(emulator).setAction(signum, action);
        }
        if (oldAction != null) {
            oldAction.set(lastAction);
        }
        return 0;
    }

    /**
     * 64-bit code has no other call. That of 32-bit code knows all 64 signals, unlike {@link #sigaction(Emulator)}.
     */
    protected final int rt_sigaction(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        if (context.getIntArg(3) != 8) { // the size of the mask
            return -UnixEmulator.EINVAL;
        }
        if (emulator.is64Bit()) {
            return sigaction(emulator);
        }
        Pointer act = context.getPointerArg(1);
        Pointer oldact = context.getPointerArg(2);
        RtSigAction32 action = act == null ? null : new RtSigAction32(act);
        if (action != null) {
            action.unpack();
        }
        return sigaction(emulator, context.getIntArg(0), action, oldact == null ? null : new RtSigAction32(oldact));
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
        return sendToThread(emulator, tgid, tid, sig, getSignals(emulator).createInfo(sig, Signals.SI_TKILL));
    }

    /**
     * abort of Android 16 raises its signal with it.
     */
    private int rt_tgsigqueueinfo(Emulator<?> emulator, Arguments arguments) {
        int tgid = arguments.getInt(0);
        int sig = arguments.getInt(2);
        return sendToThread(emulator, tgid, arguments.getInt(1), sig, readSignalInfo(arguments.getPointer(3), sig));
    }

    private int tkill(Emulator<?> emulator, int tid, int sig) {
        GuestProcess process = getProcesses(emulator).getRunning().stream().filter(running -> hasThread(emulator, running, tid)).findFirst().orElse(getProcesses(emulator).getCurrent());
        return sendToThread(emulator, process.getPid(), tid, sig, getSignals(emulator).createInfo(sig, Signals.SI_TKILL));
    }

    private boolean hasThread(Emulator<?> emulator, GuestProcess process, int tid) {
        return getProcesses(emulator).ask(process, () -> isThread(emulator, tid));
    }

    private int sendToThread(Emulator<?> emulator, int pid, int tid, int sig, SignalInfo info) {
        if (sig < 0 || sig > 64 || tid <= 0 || pid <= 0) {
            return -UnixEmulator.EINVAL;
        }
        GuestProcess process = getProcesses(emulator).find(pid);
        if (process == null || process.isEnded() || !hasThread(emulator, process, tid)) {
            return -UnixEmulator.ESRCH;
        }
        if (sig == 0) { // only checks that the thread is there
            return 0;
        }
        if (process == getProcesses(emulator).getCurrent()) {
            Signals signals = getSignals(emulator);
            return handleSignal(signals.send(signals.getThread(tid), info));
        }
        process.post(() -> {
            Signals signals = getSignals(emulator);
            Task thread = signals.getThread(tid);
            if (thread != null) { // which has ended since otherwise
                signals.send(thread, info);
            }
        });
        return 0;
    }

    protected int set_tid_address(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer tidptr = context.getPointerArg(0);
        if (log.isDebugEnabled()) {
            log.debug("set_tid_address tidptr={}", tidptr);
        }
        Task task = emulator.get(Task.TASK_KEY);
        if (task instanceof AndroidThread) {
            ((AndroidThread) task).set_tid_address(tidptr);
        }
        return getCurrentThreadId(emulator);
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
            log.warn("clock_nanosleep fails with EOPNOTSUPP for a clock that goes while the guest runs: clock={}, LR={}", clock, context.getLRPointer());
            return -UnixEmulator.EOPNOTSUPP;
        }
        if ((flags & TIMER_ABSTIME) != 0) {
            return sleep(emulator, Math.max(timeSpec.toNanos() - getClockNanos(emulator, clock), 0), null);
        }
        return sleep(emulator, timeSpec.toNanos(), rem);
    }

    /**
     * @param rem gets the time that is left when a signal comes, null for none
     */
    private int sleep(Emulator<?> emulator, long nanos, Pointer rem) {
        return waitFor(emulator, new NanoSleepWaiter(emulator, rem, nanos));
    }

    /**
     * The offset and the length have 64 bits, for which 32-bit code has two registers each.
     */
    protected final int fallocate(Emulator<?> emulator, int fd, int mode, long offset, long len) {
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
        int ret = getSharedMappings().change(emulator, file, () -> file.fallocate(mode, offset, len));
        if (ret == 0) {
            watches.post(file, FileEvents.IN_MODIFY);
        }
        return ret;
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
    static void returnErrno(Emulator<?> emulator) {
        int errno = ((AndroidElfLoader) emulator.getMemory()).takeSyscallErrno();
        int reg = emulator.is32Bit() ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0;
        Backend backend = emulator.getBackend();
        if (errno != 0 && backend.reg_read(reg).intValue() == -1) {
            backend.reg_write(reg, -errno);
        }
    }

    @Override
    public final void returnResult(Emulator<?> emulator, int result) {
        emulator.getBackend().reg_write(emulator.is32Bit() ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0, result);
        returnErrno(emulator);
    }

    @Override
    protected final int getNonBlockFlag() {
        return IOConstants.O_NONBLOCK;
    }

    @Override
    protected final int getDupCloexecCommand() {
        return AndroidFileIO.F_DUPFD_CLOEXEC;
    }

    @Override
    protected final int getDontWaitFlag() {
        return SocketIO.MSG_DONTWAIT;
    }

    @Override
    protected final boolean raisesPipeSignal(int flags) {
        return (flags & SocketIO.MSG_NOSIGNAL) == 0;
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
        Selection selection = new Selection(nfds, readfds, writefds, exceptfds);
        if (log.isDebugEnabled()) {
            log.debug("{} nfds={}, {}, waitMillis={}, LR={}", call, nfds, selection, waitMillis, emulator.getContext().getLRPointer());
        }
        if (!selection.isOpen()) {
            return -UnixEmulator.EBADF;
        }
        return waitForFiles(emulator, selection::isReady, selection::finish, waitMillis, sigmask);
    }

    /**
     * @param sigmask the signals that the thread blocks while it waits, null for those it blocks anyway
     */
    private int waitForFiles(Emulator<?> emulator, BooleanSupplier ready, IntSupplier call, long waitMillis, Pointer sigmask) {
        if (sigmask == null || ready.getAsBoolean()) {
            return waitForFiles(emulator, ready, call, waitMillis);
        }
        return waitWithMask(emulator, sigmask.getLong(0), askInThread(emulator, ready), call, waitMillis);
    }

    /**
     * @param data the last argument of pselect6: a struct with the mask of the signals and its size
     */
    static Pointer getSelectMask(Pointer data) {
        return data == null ? null : data.getPointer(0);
    }

    @Override
    protected final int read(Emulator<?> emulator, int fd, Pointer buffer, int count) {
        AndroidFileIO file = fdMap.get(fd);
        if (file == null) {
            return super.read(emulator, fd, buffer, count);
        }
        if (count == 0 && file instanceof SocketIO) {
            return 0; // it does not wait for that
        }
        if (count == 0 && file instanceof PipedFileIO) {
            return file.read(emulator.getBackend(), buffer, 0);
        }
        if (count < file.getLeastReadSize() || file instanceof EpollFD) { // whose events are not there to be read
            return -UnixEmulator.EINVAL;
        }
        return waitToRead(emulator, file, () -> onRead(file, read(emulator, file, buffer, count)));
    }

    /**
     * @param read how much, or a negative errno
     */
    private int onRead(AndroidFileIO file, int read) {
        if (read > 0) {
            watches.post(file, FileEvents.IN_ACCESS);
        }
        return read;
    }

    @Override
    protected final int pread(Emulator<?> emulator, int fd, Pointer buffer, int count, long offset) {
        return onRead(fdMap.get(fd), super.pread(emulator, fd, buffer, count, offset));
    }

    @Override
    protected final int write(Emulator<?> emulator, FileIO file, byte[] data) {
        return write(emulator, file, data, written -> onWritten(emulator, file, data, written));
    }

    /**
     * @param onEnd gets what the call returns, which may be after it has waited
     */
    final int write(Emulator<?> emulator, FileIO file, byte[] data, IntConsumer onEnd) {
        if (file instanceof LimitedFileIO) {
            return waitToWrite(emulator, (LimitedFileIO) file, data, onEnd);
        }
        int written = change(emulator, file, () -> file.write(data));
        onEnd.accept(written);
        return written;
    }

    @Override
    protected final int pwrite(Emulator<?> emulator, FileIO file, byte[] data, long offset) {
        return change(emulator, file, () -> super.pwrite(emulator, file, data, offset));
    }

    /**
     * @param call writes to the file, which its shared mappings have too
     */
    private int change(Emulator<?> emulator, FileIO file, IntSupplier call) {
        int ret = getSharedMappings().change(emulator, file, call);
        if (ret > 0) {
            watches.post((AndroidFileIO) file, FileEvents.IN_MODIFY);
        }
        return ret;
    }

    @Override
    protected final AndroidFileIO reopen(AndroidFileIO file, int oflags) {
        return file instanceof MemoryFileIO ? ((MemoryFileIO) file).reopen(oflags) : file;
    }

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
        Poll poll = new Poll(fds, nfds, this::getPollResult);
        return waitForFiles(emulator, poll::isReady, poll::finish, waitMillis, sigmask);
    }

    final int epoll_create1(Emulator<?> emulator, int flags) {
        if (log.isDebugEnabled()) {
            log.debug("epoll_create1 flags=0x{}", Integer.toHexString(flags));
        }
        if ((flags & ~IOConstants.O_CLOEXEC) != 0) {
            return -UnixEmulator.EINVAL;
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
        return epoll_wait(emulator, context.getIntArg(0), context.getPointerArg(1), context.getIntArg(2), context.getIntArg(3), sigmask);
    }

    private int epoll_pwait2(Emulator<?> emulator, Arguments arguments) {
        Pointer timeout = arguments.getOptionalPointer(3); // which has 64-bit numbers in 32-bit code too
        long waitMillis = timeout == null ? -1 : TimeUnit.SECONDS.toMillis(timeout.getLong(0)) + (timeout.getLong(8) + 999999) / 1000000;
        return epoll_wait(emulator, arguments.getInt(0), arguments.getPointer(1), arguments.getInt(2), waitMillis, arguments.getOptionalPointer(4));
    }

    /**
     * @param timeout in milliseconds, negative to wait without a limit
     */
    private int epoll_wait(Emulator<?> emulator, int epfd, Pointer events, int maxevents, long timeout, Pointer sigmask) {
        EpollFD epoll = (EpollFD) fdMap.get(epfd);
        if (log.isDebugEnabled()) {
            log.debug("epoll_wait epfd={}, events={}, maxevents={}, timeout={}, sigmask={}, epoll={}", epfd, events, maxevents, timeout, sigmask, epoll);
        }
        if (epoll == null) {
            return -UnixEmulator.EBADF;
        }
        return waitForFiles(emulator, epoll::canRead, () -> epoll.getEvents(events, maxevents), timeout, sigmask);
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
            return -UnixEmulator.EBADF;
        }
        if (!file.isSocket()) {
            return -UnixEmulator.ENOTSOCK;
        }
        int error = ((SocketIO) file).checkAccept();
        if (error != 0) {
            return error;
        }
        BooleanSupplier canAccept = file instanceof StreamSocket ? ((StreamSocket) file)::canAccept : file::canRead;
        return waitToRead(emulator, file, 0, canAccept, file.getReceiveTimeout(), () -> {
            AndroidFileIO newIO = file.accept(addr, addrlen);
            if (newIO == null) {
                return -1;
            }
            setNonBlock(emulator, newIO, flags);
            int fd = addFileIO(newIO);
            setCloseOnExec(fd, isCloseOnExecFlag(flags));
            return fd;
        });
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
        int ret = socket.connect(address, size);
        return ret == 0 ? openFile(emulator, socket, "connect", IOConstants.O_CLOEXEC) : ret;
    }

    private final SocketNames socketNames = new SocketNames();

    public final SocketNames getSocketNames() {
        return socketNames;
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
                    for (InterfaceAddress interfaceAddress : networkInterface.getInterfaceAddresses()) {
                        if (address.equals(interfaceAddress.getAddress())) {
                            list.add(new NetworkIF(networkInterface.getIndex(), networkInterface.getName(), (Inet4Address) address,
                                    (Inet4Address) interfaceAddress.getBroadcast(), null, interfaceAddress.getNetworkPrefixLength()));
                        }
                    }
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
        if (fd >= 0) {
            setNonBlock(emulator, fdMap.get(fd), flags);
            setCloseOnExec(fd, isCloseOnExecFlag(flags));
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

    private static boolean isCloseOnExecFlag(int flags) {
        return (flags & IOConstants.O_CLOEXEC) != 0;
    }

    private static final int NETLINK_ROUTE = 0;

    private int socket(Emulator<?> emulator, int domain, int type, int protocol) {
        log.debug("socket domain={}, type={}, protocol={}", domain, type, protocol);

        switch (domain) {
            case SocketIO.AF_LOCAL:
                if (isWrongProtocol(protocol, SocketIO.AF_LOCAL)) {
                    return -UnixEmulator.EPROTONOSUPPORT;
                }
                switch (type) {
                    case SocketIO.SOCK_STREAM:
                        return addFileIO(createLocalSocketIO(emulator, sdk));
                    case SocketIO.SOCK_DGRAM:
                    case SocketIO.SOCK_RAW: // the same for a local socket
                        return addFileIO(new LocalAndroidUdpSocket(emulator));
                    case SocketIO.SOCK_SEQPACKET:
                        return addFileIO(new LocalSocket(emulator, SocketIO.SOCK_SEQPACKET));
                    default:
                        return -UnixEmulator.ESOCKTNOSUPPORT;
                }
            case SocketIO.AF_INET:
            case SocketIO.AF_INET6:
                switch (type) {
                    case SocketIO.SOCK_STREAM:
                        return isWrongProtocol(protocol, SocketIO.IPPROTO_TCP) ? -UnixEmulator.EPROTONOSUPPORT : addFileIO(new TcpSocket(emulator, (short) domain));
                    case SocketIO.SOCK_RAW:
                        log.warn("Java has no raw sockets, so socket fails with EPERM, as for an app: domain={}, protocol={}", domain, protocol);
                        return -UnixEmulator.EPERM;
                    case SocketIO.SOCK_DGRAM:
                        if (protocol == (domain == SocketIO.AF_INET ? SocketIO.IPPROTO_ICMP : SocketIO.IPPROTO_ICMPV6)) {
                            log.warn("Java has no sockets for ICMP, so socket fails with EACCES, as for a group that is not in ping_group_range: domain={}", domain);
                            return -UnixEmulator.EACCES;
                        }
                        if (isWrongProtocol(protocol, SocketIO.IPPROTO_UDP)) {
                            return -UnixEmulator.EPROTONOSUPPORT;
                        }
                        try {
                            return addFileIO(new UdpSocket(emulator, (short) domain));
                        } catch (UnsupportedOperationException e) {
                            log.debug("The host has no IPv6", e);
                            return -UnixEmulator.EAFNOSUPPORT;
                        }
                    default:
                        return -UnixEmulator.ESOCKTNOSUPPORT;
                }
            case SocketIO.AF_NETLINK:
                switch (type) {
                    case SocketIO.SOCK_DGRAM:
                    case SocketIO.SOCK_RAW: // the same for netlink
                        if (protocol == NETLINK_ROUTE) {
                            return addFileIO(new NetLinkSocket(emulator, type));
                        }
                        log.warn("Of netlink there is only NETLINK_ROUTE, so socket fails with EACCES, as for an app: protocol={}", protocol);
                        return -UnixEmulator.EACCES;
                    default:
                        return -UnixEmulator.ESOCKTNOSUPPORT;
                }
        }
        log.info("socket domain={}, type={}, protocol={}", domain, type, protocol);
        emulator.getMemory().setErrno(UnixEmulator.EAFNOSUPPORT);
        return -1;
    }

    /**
     * @param protocol 0 stands for the only one that a type of socket has
     */
    private static boolean isWrongProtocol(int protocol, int only) {
        return protocol != 0 && protocol != only;
    }

    protected final int socketpair(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int domain = context.getIntArg(0);
        int flags = context.getIntArg(1);
        int type = flags & SocketIO.SOCK_TYPE_MASK;
        int protocol = context.getIntArg(2);
        Pointer sv = context.getPointerArg(3);
        log.debug("socketpair domain={}, type={}, protocol={}, sv={}", domain, type, protocol, sv);

        if (domain == SocketIO.AF_LOCAL) {
            if (isWrongProtocol(protocol, SocketIO.AF_LOCAL)) {
                return -UnixEmulator.EPROTONOSUPPORT;
            }
            switch (type) {
                case SocketIO.SOCK_STREAM:
                case SocketIO.SOCK_DGRAM:
                case SocketIO.SOCK_RAW:
                case SocketIO.SOCK_SEQPACKET: {
                    LocalSocket[] pair = LocalSocket.createPair(emulator, type == SocketIO.SOCK_RAW ? SocketIO.SOCK_DGRAM : type);
                    for (int i = 0; i < pair.length; i++) {
                        int fd = addFileIO(pair[i]);
                        setNonBlock(emulator, pair[i], flags);
                        setCloseOnExec(fd, isCloseOnExecFlag(flags));
                        sv.setInt(i * 4L, fd);
                    }
                    return 0;
                }
                default:
                    return -UnixEmulator.ESOCKTNOSUPPORT;
            }
        }
        return domain == SocketIO.AF_INET || domain == SocketIO.AF_INET6 ? -UnixEmulator.EOPNOTSUPP : -UnixEmulator.EAFNOSUPPORT;
    }

    protected void exit_group(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int status = context.getIntArg(0);
        getSignals(emulator).getTimers().clear();
        ((AndroidElfLoader) emulator.getMemory()).onExit();
        if (getProcesses(emulator).isChild()) {
            log.debug("exit_group of {}, status={}", getProcesses(emulator).getCurrent(), status);
            emulator.getThreadDispatcher().exitProcess(status);
            return;
        }
        if (log.isDebugEnabled()) {
            log.debug("exit with code: {}", status, new Exception("exit_group status=" + status));
        } else {
            System.out.println("exit with code: " + status);
        }
        if (LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
            createBreaker(emulator).debug("exit_group status=" + status);
        }
        emulator.getThreadDispatcher().exitProcess(status);
    }

    private static final int MADV_NORMAL = 0;
    private static final int MADV_DONTNEED = 4;
    private static final int MADV_FREE = 8;
    private static final int MADV_REMOVE = 9;
    private static final int MADV_POPULATE_WRITE = 23;

    protected final int madvise(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        UnidbgPointer address = context.getPointerArg(0);
        int pageSize = emulator.getPageSize();
        long start = context.getLongArg(0);
        long size = (context.getLongArg(1) + pageSize - 1) & -pageSize;
        int advice = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("madvise address={}, size=0x{}, advice={}", address, Long.toHexString(size), advice);
        }
        if (start % pageSize != 0 || !(advice >= MADV_NORMAL && advice <= MADV_DONTNEED || advice >= MADV_FREE && advice <= MADV_POPULATE_WRITE)) {
            return -UnixEmulator.EINVAL;
        }
        if (size == 0) {
            return 0;
        }
        if (address == null) {
            return -UnixEmulator.ENOMEM;
        }
        if (advice == MADV_DONTNEED) {
            discard(emulator, address, size);
        } else if (advice == MADV_REMOVE) {
            log.warn("madvise MADV_REMOVE leaves the file behind the memory as it is: address={}, size=0x{}, LR={}", address, Long.toHexString(size), context.getLRPointer());
        } // the others are for the speed, or for a child of the process
        return MappedMemory.isMapped(emulator, start, size) ? 0 : -UnixEmulator.ENOMEM;
    }

    /**
     * Anonymous memory given back reads as zero again, which the calloc of jemalloc relies on.
     */
    private void discard(Emulator<?> emulator, UnidbgPointer address, long size) {
        long discarded = 0;
        StringBuilder kept = new StringBuilder();
        for (MemoryMap map : ((AndroidElfLoader) emulator.getMemory()).getLayout()) {
            long begin = Math.max(address.peer, map.base);
            long end = Math.min(address.peer + size, map.base + map.size);
            if (begin >= end) {
                continue;
            }
            if (map.anonymous) {
                if (!map.reserved) {
                    UnidbgPointer memory = Objects.requireNonNull(UnidbgPointer.pointer(emulator, begin));
                    forEachUsed(memory, end - begin, (offset, data) -> memory.write(offset, UNUSED, 0, data.length));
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

    private static final int PR_SET_NAME = 15;
    private static final int PR_GET_NAME = 16;
    private static final int BIONIC_PR_SET_VMA = 0x53564d41;
    private static final int PR_SET_VMA_ANON_NAME = 0;
    private static final int PR_SET_PTRACER = 0x59616d61;

    /**
     * By the id of the thread. One that is not in it still has the name of the process.
     */
    private final Map<Integer, String> threadNames = new HashMap<>();

    public static final int MAX_THREAD_NAME = 15;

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
    public static int getCurrentThreadId(Emulator<?> emulator) {
        Task task = emulator.get(Task.TASK_KEY);
        return task == null ? emulator.getPid() : task.getId();
    }

    /**
     * The older kernels of Android leave out the memory of a file.
     */
    private int nameMemory(AndroidEmulator emulator, long address, long length, Pointer pointer) {
        String name = pointer == null ? null : pointer.getString(0);
        log.debug("prctl set vma addr=0x{}, len=0x{}, name={}", Long.toHexString(address), Long.toHexString(length), name);
        if (address % emulator.getPageSize() != 0) {
            return -UnixEmulator.EINVAL;
        }
        if (length == 0) {
            return 0;
        }
        AndroidElfLoader loader = (AndroidElfLoader) emulator.getMemory();
        if (isKernelBefore(emulator, 5, 17)) {
            return loader.nameMemory(address, length, name, false);
        }
        if (name != null && (name.length() >= MAX_MEMORY_NAME || !name.chars().allMatch(c -> c > 0x1f && c < 0x7f && "\\`$[]".indexOf(c) == -1))) {
            return -UnixEmulator.EINVAL;
        }
        return loader.nameMemory(address, length, name, true);
    }

    private static final int MAX_MEMORY_NAME = 80; // with the 0 at its end

    protected final int prctl(Emulator<?> emulator, int option, long arg2, Pointer arg3, long arg4, Pointer arg5) {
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
                return arg2 == PR_SET_VMA_ANON_NAME ? nameMemory((AndroidEmulator) emulator, UnidbgPointer.nativeValue(arg3), arg4, arg5) : -UnixEmulator.EINVAL;
            case PR_SET_PTRACER:
                int pid = (int) arg2;
                if (log.isDebugEnabled()) {
                    log.debug("prctl set ptracer: {}", pid);
                }
                return 0;
            default:
                return processOptions.call(emulator, option, arg2, UnidbgPointer.pointer(emulator, arg2), arg3);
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
        int flags = context.getIntArg(3);
        if ((flags & ~AT_SYMLINK_NOFOLLOW) != 0) {
            return -UnixEmulator.EINVAL;
        }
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
        return path == null ? -1 : setTimes(emulator, path, access, modify, flags == 0);
    }

    private static boolean isInvalid(TimeSpec time) {
        long nanos = time.getTvNsec();
        return nanos != UTIME_NOW && nanos != UTIME_OMIT && (nanos < 0 || nanos > 999999999);
    }

    private static FileTime getFileTime(TimeSpec time, FileTime now) {
        long nanos = time.getTvNsec();
        return nanos == UTIME_NOW ? now : nanos == UTIME_OMIT ? null : FileTime.from(Instant.ofEpochSecond(time.getTvSec(), nanos));
    }

    final int setTimes(Emulator<AndroidFileIO> emulator, String path, FileTime access, FileTime modify, boolean follow) {
        log.debug("setTimes path={}, access={}, modify={}, follow={}", path, access, modify, follow);
        FileResult<AndroidFileIO> result = lookup(emulator, path, follow);
        return result.isSuccess() ? setTimes(emulator, result.io, access, modify) : -result.errno;
    }

    private int setTimes(Emulator<?> emulator, AndroidFileIO file, FileTime access, FileTime modify) {
        Inode inode = file.getInode(emulator);
        if (inode != null) {
            inode.setTimes(access, modify);
            watches.post(file, access == null ? FileEvents.IN_MODIFY : modify == null ? FileEvents.IN_ACCESS : FileEvents.IN_ATTRIB);
        }
        return 0;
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

    /**
     * That of a device with 2 GB, of which the kernel and the modem keep some.
     */
    private static final int TOTAL_MEMORY = 0x74000000;
    private static final int FREE_MEMORY = TOTAL_MEMORY / 4;
    private static final short THREADS_OF_SYSTEM = 500;

    protected int sysinfo(Emulator<?> emulator) {
        Pointer info = emulator.getContext().getPointerArg(0);
        log.debug("sysinfo info={}", info);
        int uptime = (int) TimeUnit.NANOSECONDS.toSeconds(getUptimeNanos()) + 1; // Linux rounds up
        if (emulator.is32Bit()) {
            SysInfo32 sysInfo = new SysInfo32(info);
            sysInfo.uptime = uptime;
            sysInfo.totalRam = TOTAL_MEMORY;
            sysInfo.freeRam = FREE_MEMORY;
            sysInfo.procs = THREADS_OF_SYSTEM;
            sysInfo.mem_unit = 1;
            sysInfo.pack();
        } else {
            SysInfo64 sysInfo = new SysInfo64(info);
            sysInfo.uptime = uptime;
            sysInfo.totalRam = TOTAL_MEMORY;
            sysInfo.freeRam = FREE_MEMORY;
            sysInfo.procs = THREADS_OF_SYSTEM;
            sysInfo.mem_unit = 1;
            sysInfo.pack();
        }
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

    private static final int X_OK = 1, W_OK = 2;

    protected int faccessat(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        String path = getPath(emulator, context.getIntArg(0), context.getPointerArg(1));
        return path == null ? -1 : faccessat(emulator, path, context.getIntArg(2));
    }

    /**
     * Root may read and write any file, but execute only one that somebody may. What cannot be opened for writing, as the files of an
     * app that the system has installed, is no different here.
     */
    protected final int faccessat(Emulator<AndroidFileIO> emulator, String path, int mode) {
        FileResult<AndroidFileIO> result = lookup(emulator, path);
        int ret = result.isSuccess() ? 0 : -result.errno;
        Inode inode = ret == 0 ? result.io.getInode(emulator) : null;
        if (inode != null && ((mode & X_OK) != 0 && !(result.io instanceof DirectoryFileIO) && inode.isNotExecutable() || credentials.isRefused(inode, mode & 07))) {
            ret = -UnixEmulator.EACCES;
        }
        if (ret == 0 && (mode & W_OK) != 0 && !(result.io instanceof FifoFileIO)) {
            FileResult<AndroidFileIO> writable = resolve(emulator, path, IOConstants.O_WRONLY);
            if (writable != null && !writable.isSuccess() && (writable.errno == UnixEmulator.EACCES || writable.errno == UnixEmulator.EROFS)) {
                ret = -writable.errno;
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
        if ((flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | AT_NO_AUTOMOUNT)) != 0) {
            return -UnixEmulator.EINVAL;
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
        AndroidFileIO link = emulator.getFileSystem().getLink(pathname);
        return link == null ? stat64(emulator, pathname, statbuf) : link.fstat(emulator, createStat(emulator, statbuf));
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

    @Override
    protected final int checkOpen(Emulator<AndroidFileIO> emulator, AndroidFileIO file, int oflags) {
        if (file instanceof FifoFileIO) {
            return ((FifoFileIO) file).isRefused() ? UnixEmulator.ENXIO : 0;
        }
        Inode inode = file.getInode(emulator);
        return inode != null && inode.isSocket() && (oflags & IOConstants.O_PATH) == 0 ? UnixEmulator.ENXIO : 0;
    }

    /**
     * @param mode the permission bits when the call makes the file
     */
    final int open(Emulator<AndroidFileIO> emulator, String path, int oflags, int mode) {
        if ("/data/misc/zoneinfo/current/tzdata".equals(path) || "/dev/pmsg0".equals(path)) {
            return -UnixEmulator.ENOENT;
        }
        if (((LinuxFileSystem) emulator.getFileSystem()).isRefused(path, oflags)) {
            log("open is refused by the permissions of the file: path=" + path + ", oflags=0x" + Integer.toHexString(oflags), emulator, true);
            return -UnixEmulator.EACCES;
        }
        int fd = open(emulator, path, oflags);
        log("open path=" + path + ", oflags=0x" + Integer.toHexString(oflags) + ", mode=0" + Integer.toOctalString(mode) + ", fd=" + fd + ", from=" + emulator.getContext().getLRPointer(), emulator, fd == -1);
        if (fd == -1) {
            return -emulator.getMemory().getLastErrno();
        }
        setCloseOnExec(fd, isCloseOnExecFlag(oflags));
        AndroidFileIO file = fdMap.get(fd);
        Inode inode = (oflags & IOConstants.O_CREAT) == 0 ? null : file.getInode(emulator);
        boolean created = inode != null && inode.create(applyMask(mode & 07777));
        if ((oflags & IOConstants.O_TRUNC) != 0 && !created) {
            watches.post(file, FileEvents.IN_MODIFY);
        }
        IntSupplier onOpen = () -> {
            if ((oflags & IOConstants.O_PATH) == 0) {
                watches.post(file, FileEvents.IN_OPEN);
            }
            return fd;
        };
        return file instanceof FifoFileIO ? waitToOpen(emulator, fd, ((FifoFileIO) file)::isOpen, onOpen) : onOpen.getAsInt();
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
            int ret = io.getdents64(dirp, size);
            if (ret >= 0) {
                watches.post(io, FileEvents.IN_ACCESS);
            }
            return ret;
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
        if (oldfd == newfd || (flags & ~IOConstants.O_CLOEXEC) != 0) {
            return -UnixEmulator.EINVAL;
        }
        int fd = dup2(oldfd, newfd);
        if (fd >= 0) {
            setCloseOnExec(fd, isCloseOnExecFlag(flags));
        }
        return fd;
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
     * The functions of bionic that call clone for pthread_create differ in the stack that they give the child. What follows
     * the first four arguments is in other registers in 32-bit code.
     *
     * @param fork that of the subclass
     */
    final int clone(Emulator<?> emulator, IntSupplier fork, Pointer ctid, UnidbgPointer fn, UnidbgPointer arg) {
        RegisterContext context = emulator.getContext();
        int flags = context.getIntArg(0);
        UnidbgPointer child_stack = context.getPointerArg(1);
        Pointer pid = context.getPointerArg(2);
        UnidbgPointer tls = context.getPointerArg(3);
        if ((flags & CLONE_THREAD) == 0) {
            cloneCall = new CloneCall(flags, child_stack, pid, tls, ctid);
            try {
                return (flags & CLONE_VM) == 0 ? fork.getAsInt() : startProcess(emulator, cloneCall);
            } finally {
                cloneCall = null;
            }
        }
        long pc = context.getPCPointer().peer;
        Module module = emulator.getMemory().findModuleByAddress(pc);
        if (module != null && "libc.so".equals(module.name)) {
            if ((flags & CLONE_SETTLS) != 0) {
                // http://androidxref.com/6.0.1_r10/xref/bionic/libc/arch-arm/bionic/__bionic_clone.S#49
                return bionic_clone(emulator, flags, child_stack, pid, tls, ctid, fn, arg);
            }
            Symbol function = module.findSymbolByName("__pthread_clone", false);
            if (function != null && pc > function.getAddress() && pc - function.getAddress() < 0x40) {
                return pthread_clone(emulator);
            }
        }
        return startThread(emulator, flags, child_stack, pid, tls, ctid);
    }

    /**
     * Any other call, that of the function clone of bionic included.
     */
    private int startThread(Emulator<?> emulator, int flags, UnidbgPointer child_stack, Pointer pid, UnidbgPointer tls, Pointer ctid) {
        int threadId = createThreadId(emulator);
        if (log.isDebugEnabled()) {
            log.debug("clone child_stack={}, thread_id={}, pid={}, tls={}, ctid={}, flags={}, LR={}", child_stack, threadId, pid, tls, ctid, cloneFlags(flags), emulator.getContext().getLRPointer());
        }
        scheduling.inherit(emulator, threadId);
        processOptions.inherit(emulator, threadId);
        emulator.getThreadDispatcher().addThread(new ClonedThread(emulator, threadId, child_stack,
                (flags & CLONE_SETTLS) == 0 ? null : tls, (flags & CLONE_CHILD_CLEARTID) == 0 ? null : ctid));
        setThreadId(flags, threadId, pid, ctid);
        return threadId;
    }

    private static void setThreadId(int flags, int threadId, Pointer pid, Pointer ctid) {
        if ((flags & CLONE_PARENT_SETTID) != 0) {
            pid.setInt(0, threadId);
        }
        if ((flags & CLONE_CHILD_SETTID) != 0) {
            ctid.setInt(0, threadId);
        }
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
        int threadId = createThreadId(emulator);

        UnidbgPointer fn = child_stack.getPointer(0);
        child_stack = child_stack.share(emulator.getPointerSize(), 0);
        UnidbgPointer arg = child_stack.getPointer(0);
        child_stack = child_stack.share(emulator.getPointerSize(), 0);

        if (emulator.is64Bit()) { // KitKatThread is of ARM32
            throw new UnsupportedOperationException();
        }
        if (log.isDebugEnabled()) {
            log.debug("pthread_clone child_stack={}, thread_id={}, fn={}, arg={}, flags={}", child_stack, threadId, fn, arg, cloneFlags(flags));
        }
        if (verbose) {
            System.out.printf("pthread_clone fn=%s%n", fn);
        }
        scheduling.inherit(emulator, threadId);
        processOptions.inherit(emulator, threadId);
        emulator.getThreadDispatcher().addThread(new KitKatThread(threadId, emulator.getReturnAddress(), child_stack, fn, arg));
        return threadId;
    }

    protected final int bionic_clone(Emulator<?> emulator, int flags, UnidbgPointer child_stack, Pointer pid, UnidbgPointer tls, Pointer ctid, UnidbgPointer fn, UnidbgPointer arg) {
        int threadId = createThreadId(emulator);
        if (log.isDebugEnabled()) {
            log.debug("bionic_clone child_stack={}, thread_id={}, pid={}, tls={}, ctid={}, fn={}, arg={}, flags={}", child_stack, threadId, pid, tls, ctid, fn, arg, cloneFlags(flags));
        }
        if (verbose) {
            System.out.printf("bionic_clone fn=%s, LR=%s%n", fn, emulator.getContext().getLRPointer());
        }
        scheduling.inherit(emulator, threadId);
        processOptions.inherit(emulator, threadId);
        UnidbgPointer stack = child_stack.share(2L * emulator.getPointerSize(), 0); // from which __bionic_clone takes fn and arg
        Pointer cleared = (flags & CLONE_CHILD_CLEARTID) == 0 ? null : ctid;
        emulator.getThreadDispatcher().addThread(getSdk() == BionicLinker.SDK ?
                new BaklavaThread(emulator, fn, arg, cleared, threadId, stack, tls) :
                new MarshmallowThread(emulator, fn, arg, cleared, threadId, stack));
        setThreadId(flags, threadId, pid, ctid);
        return threadId;
    }

    protected int execve(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer filename = context.getPointerArg(0);
        assert filename != null;
        List<String> args = readStrings(emulator, context.getPointerArg(1));
        List<String> env = readStrings(emulator, context.getPointerArg(2));
        if (log.isDebugEnabled()) {
            log.debug("execve filename={}, args={}, env={}", filename.getString(0), args, env);
        }
        if (emulator.is32Bit() && LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
            createBreaker(emulator).debug("execve: " + filename.getString(0));
        }
        if (programRunner != null && getProcesses(emulator).isChild()) {
            Program program = new Program(filename.getString(0), args, env, fdMap.get(IO.FD_STDOUT), fdMap.get(IO.FD_STDERR));
            try {
                int status = programRunner.run(emulator, program);
                if (status != ProgramRunner.NOT_FOUND) {
                    emulator.getThreadDispatcher().exitProcess(status);
                    return 0;
                }
            } catch (IOException e) {
                throw new IllegalStateException("run " + program, e);
            }
        }
        String path = filename.getString(0);
        if (missingPrograms.add(path.substring(path.lastIndexOf('/') + 1))) { // execvp looks for one in all directories of PATH
            log.warn("The guest starts a program, which fails with ENOENT unless a ProgramRunner runs it, see AndroidSyscallHandler.setProgramRunner: filename={}, args={}, LR={}", path, args, context.getLRPointer());
        }
        return -UnixEmulator.ENOENT;
    }

    /**
     * The names of those that the log has told of.
     */
    private final Set<String> missingPrograms = new HashSet<>();

    private ProgramRunner programRunner;

    /**
     * @param programRunner gets the programs that the children of the guest start, each of which is not found without one
     */
    public void setProgramRunner(ProgramRunner programRunner) {
        this.programRunner = programRunner;
    }

    private LinuxLocks locks; // null before the first lock

    private LinuxLocks getLocks(Emulator<AndroidFileIO> emulator) {
        if (locks == null) {
            locks = new LinuxLocks(this, emulator);
        }
        return locks;
    }

    @Override
    @SuppressWarnings("unchecked")
    protected int fcntl(Emulator<?> emulator, int fd, int cmd, long arg) {
        AndroidFileIO file = fdMap.get(fd);
        LinuxLocks locks = getLocks((Emulator<AndroidFileIO>) emulator);
        return file != null && locks.isCommand(cmd) ? locks.fcntl(file, cmd, UnidbgPointer.pointer(emulator, arg)) : super.fcntl(emulator, fd, cmd, arg);
    }

    @Override
    protected final void onDescriptorClosed(AndroidFileIO file) {
        if (locks != null) {
            locks.onDescriptorClosed(file);
        }
    }

    @Override
    protected final void onClosed(AndroidFileIO file) {
        watches.onClosed(file);
        if (locks != null) {
            locks.onClosed(file);
        }
    }

    /**
     * The arguments of a clone that makes a process.
     */
    private static final class CloneCall {

        private static final CloneCall FORK = new CloneCall(0, null, null, null, null);
        private static final CloneCall VFORK = new CloneCall(CLONE_VM | CLONE_VFORK, null, null, null, null);

        private final int flags;
        private final UnidbgPointer stack; // null for that of the parent
        private final Pointer parentId;
        private final UnidbgPointer tls;
        private final Pointer childId;

        private CloneCall(int flags, UnidbgPointer stack, Pointer parentId, UnidbgPointer tls, Pointer childId) {
            this.flags = flags;
            this.stack = stack;
            this.parentId = parentId;
            this.tls = tls;
            this.childId = childId;
        }
    }

    /**
     * That which calls fork of the subclass, null for the system call fork.
     */
    private CloneCall cloneCall;

    /**
     * Makes a child that has a copy of the memory, see {@link GuestProcesses}.
     *
     * @return never, the thread leaves the call to get the pid of the child
     */
    final int forkProcess(Emulator<?> emulator) {
        return startProcess(emulator, cloneCall == null ? CloneCall.FORK : cloneCall);
    }

    /**
     * The child runs on the memory of the parent, whose thread goes on once the child has ended.
     */
    protected final int vfork(Emulator<?> emulator) {
        return startProcess(emulator, CloneCall.VFORK);
    }

    private int startProcess(Emulator<?> emulator, CloneCall call) {
        int pid = createThreadId(emulator);
        if (log.isDebugEnabled()) {
            log.debug("start child pid={}, stack={}, flags={}, LR={}", pid, call.stack, cloneFlags(call.flags), emulator.getContext().getLRPointer());
        }
        if ((call.flags & (CLONE_FILES | CLONE_FS | CLONE_SIGHAND)) != 0) {
            log.warn("The child {} has copies of what it should share with its parent: flags={}, LR={}", pid, cloneFlags(call.flags), emulator.getContext().getLRPointer());
        }
        scheduling.inherit(emulator, pid);
        processOptions.inherit(emulator, pid);
        emulator.getThreadDispatcher().fork(pid, (call.flags & CLONE_VM) != 0, (call.flags & CLONE_VFORK) != 0, child -> {
            Backend backend = emulator.getBackend();
            boolean is32Bit = emulator.is32Bit();
            backend.reg_write(is32Bit ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0, 0);
            if (call.stack != null) {
                backend.reg_write(is32Bit ? ArmConst.UC_ARM_REG_SP : Arm64Const.UC_ARM64_REG_SP, call.stack.peer);
            }
            if ((call.flags & CLONE_SETTLS) != 0) {
                backend.reg_write(is32Bit ? ArmConst.UC_ARM_REG_C13_C0_3 : Arm64Const.UC_ARM64_REG_TPIDR_EL0, call.tls.peer);
            }
            if ((call.flags & CLONE_PARENT_SETTID) != 0) {
                call.parentId.setInt(0, pid);
            }
            if ((call.flags & CLONE_CHILD_SETTID) != 0) {
                getProcesses(emulator).writeMemory(child, UnidbgPointer.nativeValue(call.childId), ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(pid).array());
            }
        });
        throw new ThreadContextSwitchException().setReturnValue(pid);
    }

    @Override
    public final Runnable saveProcess(GuestProcess process) {
        Signals signals = this.signals;
        int persona = this.persona;
        List<Runnable> states = Arrays.asList(super.saveProcess(process), credentials.save(), processOptions.save(), limits.save());
        return () -> {
            states.forEach(Runnable::run);
            this.signals = signals;
            this.persona = persona;
        };
    }

    /**
     * A child has the handlers, but neither the signals that wait nor the timers.
     */
    @Override
    public final void onForked(Emulator<?> emulator, GuestProcess parent, GuestProcess child) {
        Map<Integer, SigAction> actions = getSignals(emulator).getActions();
        actions.replaceAll((signum, action) -> action.copy(emulator));
        signals = new Signals(emulator);
        signals.setActions(actions);
        processOptions.onForked();
        processIds.addChild(parent, child);
    }

    @Override
    public final void onProcessEnd(Emulator<?> emulator, GuestProcess child) {
        super.onProcessEnd(emulator, child);
        child.setUser(credentials.getUid());
        getTracing(emulator).onProcessEnd(child);
    }

    /**
     * One that ignores the signal does not have to wait for its children.
     */
    @Override
    public final void onChildEnded(Emulator<?> emulator, GuestProcess child) {
        Signals signals = getSignals(emulator);
        SigAction action = signals.getAction(Signals.SIGCHLD);
        if (action != null && action.leavesNoChildren()) {
            getProcesses(emulator).remove(child);
        }
        signals.sendToProcess(new SignalInfo(signals.createChildInfo(child)));
    }

    private ThreadTracing tracing;

    private ThreadTracing getTracing(Emulator<?> emulator) {
        if (tracing == null) {
            tracing = new ThreadTracing(emulator);
        }
        return tracing;
    }

    final int ptrace(Emulator<?> emulator, int request, int tid, Pointer addr, Pointer data) {
        return getTracing(emulator).call(request, tid, addr, data);
    }

    /**
     * @return the process that traces a thread, 0 without one
     */
    final int getTracer(int tid) {
        return tracing == null ? 0 : tracing.getTracer(tid);
    }

    private static final int WAIT_OPTIONS = 0xe000000b; // WNOHANG, WUNTRACED, WCONTINUED, __WNOTHREAD, __WALL and __WCLONE

    protected int wait4(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int pid = context.getIntArg(0);
        Pointer wstatus = context.getPointerArg(1);
        int options = context.getIntArg(2);
        Pointer rusage = context.getPointerArg(3);
        if (log.isDebugEnabled()) {
            log.debug("wait4 pid={}, wstatus={}, options=0x{}, rusage={}, LR={}", pid, wstatus, Integer.toHexString(options), rusage, context.getLRPointer());
        }
        if ((options & ~WAIT_OPTIONS) != 0) {
            return -UnixEmulator.EINVAL;
        }
        if (getTracing(emulator).isTracee(pid)) {
            clearUsage(emulator, rusage);
            return getTracing(emulator).waitFor(pid, wstatus, (options & WNOHANG) == 0);
        }
        return waitForChild(emulator, processIds.select(emulator, pid), true, (options & WNOHANG) == 0, child -> {
            getProcesses(emulator).remove(child);
            if (wstatus != null) {
                wstatus.setInt(0, child.getWaitStatus());
            }
            clearUsage(emulator, rusage);
            return child.getPid();
        });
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
        Predicate<GuestProcess> selected = idtype == P_ALL ? child -> true : idtype == P_PID ? child -> child.getPid() == id : processIds.isInGroup(id);
        Signals signals = getSignals(emulator);
        if (info != null && (options & WNOHANG) != 0) {
            info.setMemory(0, signals.getChildInfoSize(), (byte) 0); // which it is when no child has ended
        }
        return waitForChild(emulator, selected, (options & WEXITED) != 0, (options & WNOHANG) == 0, child -> {
            if ((options & WNOWAIT) == 0) {
                getProcesses(emulator).remove(child);
            }
            if (info != null) {
                info.write(0, signals.createChildInfo(child), 0, signals.getChildInfoSize());
            }
            clearUsage(emulator, rusage);
            return 0;
        });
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

    protected final int sendmsg(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer msg = context.getPointerArg(1);
        int flags = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("sendmsg sockfd={}, msg={}, flags=0x{}", sockfd, msg, Integer.toHexString(flags));
        }

        AndroidFileIO file = fdMap.get(sockfd);
        if (file == null || !file.isSocket()) {
            return file == null ? -UnixEmulator.EBADF : -UnixEmulator.ENOTSOCK;
        }
        MessageHeader message = new MessageHeader(emulator, msg);
        return file instanceof LimitedFileIO ? waitToWrite(emulator, createMessageWaiter(emulator, (LimitedFileIO) file, message, flags)) : sendmsg(emulator, (SocketIO) file, message, flags);
    }

    private static int sendmsg(Emulator<?> emulator, SocketIO socket, MessageHeader message, int flags) {
        byte[] data = getMessageData(socket, message);
        Ancillary ancillary = new Ancillary();
        int error = socket.readControl(emulator, message.getControlData(), ancillary);
        return error == 0 ? socket.sendMessage(data, ancillary, flags, message.getName(), message.getNameLength()) : error;
    }

    /**
     * @param file a socket
     */
    private WriteWaiter createMessageWaiter(Emulator<?> emulator, LimitedFileIO file, MessageHeader message, int flags) {
        SocketIO socket = (SocketIO) file;
        byte[] data = getMessageData(socket, message);
        Ancillary ancillary = new Ancillary();
        int error = socket.readControl(emulator, message.getControlData(), ancillary);
        Pointer name = message.getName();
        int nameLength = message.getNameLength();
        return createWriteWaiter(emulator, file, data, flags,
                rest -> error == 0 ? socket.sendMessage(rest, ancillary, flags | SocketIO.MSG_DONTWAIT, name, nameLength) : error);
    }

    private static byte[] getMessageData(SocketIO socket, MessageHeader message) {
        byte[] data = message.getData();
        if (log.isDebugEnabled()) {
            Inspector.inspect(data, "sendmsg file=" + socket);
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
        if (file == null || !file.isSocket()) {
            return file == null ? -UnixEmulator.EBADF : -UnixEmulator.ENOTSOCK;
        }
        MessageReception reception = new MessageReception(emulator, (SocketIO) file, new MessageHeader(emulator, msg), flags);
        return receive(emulator, (SocketIO) file, reception.getCapacity(), flags, reception::receive, reception::finish);
    }

    @Override
    protected final int receive(Emulator<?> emulator, AndroidFileIO file, Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        int receiveFlags = flags & (SocketIO.MSG_PEEK | SocketIO.MSG_TRUNC);
        return receive(emulator, (SocketIO) file, len, flags,
                offset -> file.recvfrom(emulator.getBackend(), offset == 0 ? buf : buf.share(offset), len - offset, receiveFlags, src_addr, addrlen), IntUnaryOperator.identity());
    }

    /**
     * @param call  receives behind as many bytes as it gets, and gives the size
     * @param onEnd gets the size of all of it, or a negative errno, and gives what the call of the guest returns
     */
    private int receive(Emulator<?> emulator, SocketIO socket, int len, int flags, IntUnaryOperator call, IntUnaryOperator onEnd) {
        int error = socket.checkReceive(flags);
        if (error != 0) {
            return error;
        }
        if (!socket.waitsForAll(flags) || isNonBlock(emulator, socket, flags)) {
            return waitToRead(emulator, socket, flags, () -> onEnd.applyAsInt(call.applyAsInt(0)));
        }
        ReceiveAllWaiter waiter = new ReceiveAllWaiter(socket, len, flags, call, onEnd);
        if (waiter.canDispatch()) {
            return waiter.getResult();
        }
        return waitFor(emulator, waiter);
    }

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
        AndroidFileIO file = fdMap.get(sockfd);
        if (file == null || !file.isSocket()) {
            return file == null ? -UnixEmulator.EBADF : -UnixEmulator.ENOTSOCK;
        }
        int count = Math.min(vlen, MAX_MESSAGES);
        if (file instanceof LimitedFileIO) {
            SendMessagesWaiter waiter = new SendMessagesWaiter(index -> createMessageWaiter(emulator, (LimitedFileIO) file, MessageHeader.at(emulator, messages, index), flags),
                    (index, sent) -> MessageHeader.at(emulator, messages, index).setLength(sent), count);
            if (!waiter.canDispatch()) {
                return waitFor(emulator, waiter);
            }
            return waiter.getResult() == -UnixEmulator.EAGAIN ? failWithoutWaiting(emulator) : waiter.getResult();
        }
        for (int i = 0; i < count; i++) {
            MessageHeader message = MessageHeader.at(emulator, messages, i);
            int sent = sendmsg(emulator, (SocketIO) file, message, flags);
            if (sent < 0) {
                return i == 0 ? sent : i;
            }
            message.setLength(sent);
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
        if (file == null || !file.isSocket()) {
            return file == null ? -UnixEmulator.EBADF : -UnixEmulator.ENOTSOCK;
        }
        SocketIO socket = (SocketIO) file;
        int error = socket.checkReceive(flags);
        if (error != 0) {
            return error;
        }
        MessagesWaiter waiter = new MessagesWaiter(file, index -> {
            MessageHeader message = MessageHeader.at(emulator, messages, index);
            MessageReception reception = new MessageReception(emulator, socket, message, flags);
            int received = reception.finish(reception.receive(0));
            if (received >= 0) {
                message.setLength(received);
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
        if (!waiter.canDispatch()) {
            return waitFor(emulator, waiter);
        }
        return waiter.getResult() == -UnixEmulator.EAGAIN ? failWithoutWaiting(emulator) : waiter.getResult();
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
    private static final int CLOCK_TAI = 11; // the time of day until something tells the kernel of the leap seconds

    private final long nanoTime = System.nanoTime();

    /**
     * @return the time since the system started, as CLOCK_MONOTONIC and CLOCK_BOOTTIME tell it
     */
    public final long getUptimeNanos() {
        return System.nanoTime() - nanoTime;
    }

    /**
     * @return the time of day
     */
    public final long getTimeMillis() {
        return currentTimeMillis();
    }

    private long getClockNanos(Emulator<?> emulator, int clk_id) {
        LongSupplier runClock = getRunClock(emulator, clk_id);
        if (runClock != null) {
            return runClock.getAsLong();
        }
        boolean isTimeOfDay = clk_id == CLOCK_REALTIME || clk_id == CLOCK_REALTIME_COARSE || clk_id == CLOCK_REALTIME_ALARM || clk_id == CLOCK_TAI;
        return isTimeOfDay ? currentTimeMillis() * 1000000L : getUptimeNanos();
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
            log.warn("The clock of a file is not there, a call with it fails with EINVAL: clk_id=0x{}", Integer.toHexString(clk_id));
            return null;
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
            default:
                return clk_id > CLOCK_TAI || clk_id == CLOCK_SGI_CYCLE ? -UnixEmulator.EINVAL : 0;
        }
    }

    /**
     * @return whether there is no clock of the number: neither that of the time of day, nor one that counts from the start, nor
     * one that goes while code of the guest runs
     */
    private boolean isUnknownClock(Emulator<?> emulator, int clk_id) {
        return clk_id < 0 ? getRunClock(emulator, clk_id) == null : clk_id > CLOCK_TAI || clk_id == CLOCK_SGI_CYCLE;
    }

    /**
     * That of the clocks that the timer interrupt moves, which goes 250 times in a second.
     */
    private static final long COARSE_NANOS = 4000000;

    private int clock_getres(Emulator<?> emulator, Arguments arguments) {
        int clk_id = arguments.getInt(0);
        if (isUnknownClock(emulator, clk_id)) {
            return -UnixEmulator.EINVAL;
        }
        TimeSpec resolution = TimeSpec.createTimeSpec(emulator, arguments.getOptionalPointer(1));
        if (resolution != null) {
            resolution.setNanos(clk_id == CLOCK_REALTIME_COARSE || clk_id == CLOCK_MONOTONIC_COARSE ? COARSE_NANOS : 1);
            resolution.pack();
        }
        return 0;
    }

    protected int clock_gettime(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return clock_gettime(emulator, context.getIntArg(0), context.getPointerArg(1));
    }

    protected final int clock_gettime(Emulator<?> emulator, int clk_id, Pointer tp) {
        if (isUnknownClock(emulator, clk_id)) {
            return -UnixEmulator.EINVAL;
        }
        long offset = getClockNanos(emulator, clk_id);
        long tv_sec = offset / 1000000000L;
        long tv_nsec = offset % 1000000000L;
        if (log.isDebugEnabled()) {
            log.debug("clock_gettime clk_id={}, tp={}, offset={}, tv_sec={}, tv_nsec={}", clk_id, tp, offset, tv_sec, tv_nsec);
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

    private static final int MAP_TYPE = 0xf;

    final long mmap(Emulator<?> emulator, long start, long length, int prot, int flags, int fd, long offset) {
        if ((flags & MAP_TYPE) == 0) { // neither shared nor private, which Java code may leave out
            return -UnixEmulator.EINVAL;
        }
        return emulator.getMemory().mmap2(start, length, prot, flags, fd, offset);
    }

    protected final int mprotect(Emulator<?> emulator, long address, long length, int prot) {
        if (log.isDebugEnabled()) {
            log.debug("mprotect address=0x{}, length=0x{}, prot=0x{}", Long.toHexString(address), Long.toHexString(length), Integer.toHexString(prot));
        }
        int pageSize = emulator.getPageSize();
        if (address % pageSize != 0) {
            return -UnixEmulator.EINVAL;
        }
        if ((prot & UnicornConst.UC_PROT_WRITE) != 0 && length != 0 && getSharedMappings().isReadOnly(address, address + ARM.alignSize(length, pageSize))) {
            return -UnixEmulator.EACCES;
        }
        return emulator.getMemory().mprotect(address, length, prot);
    }

    protected final int munmap(Emulator<?> emulator, long start, long length) {
        if (log.isDebugEnabled()) {
            log.debug("munmap start=0x{}, length=0x{}, LR={}", Long.toHexString(start), Long.toHexString(length), emulator.getContext().getLRPointer());
        }
        if (start % emulator.getPageSize() != 0 || length == 0) {
            return -UnixEmulator.EINVAL;
        }
        emulator.getMemory().munmap(start, length);
        return 0;
    }

    protected int ftruncate(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return ftruncate(emulator, context.getIntArg(0), emulator.is64Bit() ? context.getLongArg(1) : context.getIntArg(1));
    }

    @Override
    protected int ftruncate(Emulator<?> emulator, FileIO file, long length) {
        int ret = getSharedMappings().change(emulator, file, () -> super.ftruncate(emulator, file, length));
        if (ret == 0) {
            watches.post((AndroidFileIO) file, FileEvents.IN_MODIFY);
        }
        return ret;
    }

    /**
     * That of 64-bit code.
     */
    protected int truncate(Emulator<AndroidFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        String path = getPath(emulator, IO.AT_FDCWD, context.getPointerArg(0));
        return path == null ? -1 : truncate(emulator, path, context.getLongArg(1));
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

    private static final int SYS_NMLN = 65;

    /**
     * @return what the guest reads from /proc/version. {@link AndroidResolver} has that of the kernel in the release of Android
     * that the libraries are from.
     */
    private String getKernelVersion(AndroidEmulator emulator) {
        FileResult<AndroidFileIO> result = lookup(emulator, "/proc/version");
        if (result.isSuccess()) {
            com.sun.jna.Memory memory = new com.sun.jna.Memory(emulator.getPageSize());
            int size = result.io.read(emulator.getBackend(), memory, (int) memory.size());
            result.io.close();
            return new String(memory.getByteArray(0, size), StandardCharsets.UTF_8);
        }
        try {
            return IOUtils.toString(Objects.requireNonNull(AndroidSyscallHandler.class.getResource("/android/sdk23/proc/version")), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * @return the version of the kernel, such as 3.10.73-gea58e70
     */
    public final String getKernelRelease(AndroidEmulator emulator) {
        return getKernelVersion(emulator).split(" ")[2]; // Linux version 3.10.73-gea58e70 (android-build@...) ...
    }

    private String[] kernelRelease;

    /**
     * @return whether the kernel is older than this version
     */
    public final boolean isKernelBefore(AndroidEmulator emulator, int major, int minor) {
        if (kernelRelease == null) {
            kernelRelease = getKernelRelease(emulator).split("\\.");
        }
        int kernelMajor = Integer.parseInt(kernelRelease[0]);
        return kernelMajor < major || kernelMajor == major && Integer.parseInt(kernelRelease[1]) < minor;
    }

    /**
     * @return the CPU of the device that the libraries are from, as its kernel calls it
     */
    public final String getMachine(Emulator<?> emulator) {
        return emulator.is64Bit() ? "aarch64" : getSdk() == 19 ? "armv7l" : "armv8l";
    }

    protected int uname(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer buf = context.getPointerArg(0);
        if (log.isDebugEnabled()) {
            log.debug("uname buf={}", buf);
        }

        // Linux version 3.10.73-gea58e70 (android-build@...) (gcc version ...) #1 SMP PREEMPT Fri Sep 25 17:52:25 UTC 2015
        String kernel = getKernelVersion((AndroidEmulator) emulator);
        String release = kernel.split(" ")[2];
        String version = kernel.substring(kernel.indexOf('#')).trim();
        String[] names = {"Linux", "localhost", release, version, getMachine(emulator), "localdomain"};
        for (int i = 0; i < names.length; i++) {
            buf.share((long) i * SYS_NMLN).setString(0, names[i]);
        }

        return 0;
    }

    protected int gettimeofday(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer tv = context.getPointerArg(0);
        Pointer tz = context.getPointerArg(1);
        return gettimeofday(emulator, tv, tz);
    }
}
