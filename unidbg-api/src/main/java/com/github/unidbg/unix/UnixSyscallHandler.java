package com.github.unidbg.unix;

import com.github.unidbg.Emulator;
import com.github.unidbg.Family;
import com.github.unidbg.Module;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.backend.EventMemHook;
import com.github.unidbg.arm.backend.GuestFaultException;
import com.github.unidbg.arm.backend.MemoryAccessException;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.debugger.Breaker;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.memory.MemRegion;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.signal.AbstractSignals;
import com.github.unidbg.spi.SyscallHandler;
import com.github.unidbg.thread.GuestProcess;
import com.github.unidbg.thread.GuestProcesses;
import com.github.unidbg.thread.MainTask;
import com.github.unidbg.thread.Task;
import com.github.unidbg.unix.struct.TimeVal32;
import com.github.unidbg.unix.struct.TimeVal64;
import com.github.unidbg.unix.struct.TimeZone;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.Syscall;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.DataOutput;
import java.io.IOException;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Arrays;
import java.util.Calendar;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;

public abstract class UnixSyscallHandler<T extends NewFileIO> implements SyscallHandler<T> {

    private static final Logger log = LoggerFactory.getLogger(UnixSyscallHandler.class);

    private static final int O_RDONLY = 0, O_WRONLY = 1; // the same on Linux and Darwin

    private final List<IOResolver<T>> resolvers = new ArrayList<>(5);

    protected final Map<Integer, T> fdMap = new TreeMap<>();

    /**
     * The descriptors with FD_CLOEXEC. Another one for the same file need not have it.
     */
    private final BitSet closeOnExec = new BitSet();

    public final boolean isCloseOnExec(int fd) {
        return closeOnExec.get(fd);
    }

    public final void setCloseOnExec(int fd, boolean closes) {
        closeOnExec.set(fd, closes);
    }

    @Override
    public T getFileIO(int fd) {
        return fdMap.get(fd);
    }

    @Override
    public void closeFileIO(int fd) {
        removeFile(fd);
    }

    /**
     * Takes a descriptor away. Those that dup made share a file, which is closed with the last one.
     * @return the file of the descriptor, null when it is not open
     */
    protected final T removeFile(int fd) {
        T file = fdMap.remove(fd);
        if (file == null) {
            return null;
        }
        closeOnExec.clear(fd);
        onDescriptorClosed(file);
        releaseFile(file);
        return file;
    }

    /**
     * A descriptor of the file is gone: closes the file when that was the last one.
     */
    protected final void releaseFile(T file) {
        if (closeUnused(file)) {
            onClosed(file);
        }
    }

    /**
     * Closes a file unless it still is open somewhere.
     *
     * @return whether it did
     */
    public final boolean closeUnused(T file) {
        boolean unused = isUnused(file);
        if (unused) {
            file.close();
        }
        return unused;
    }

    /**
     * A descriptor of a file goes, before the file is closed with the last one.
     */
    protected void onDescriptorClosed(T file) {
    }

    /**
     * The guest closed the last descriptor of the file.
     */
    protected void onClosed(T file) {
    }

    /**
     * @return whether the file is open nowhere: neither by a descriptor of a process, nor without one
     */
    protected boolean isUnused(T file) {
        return !fdMap.containsValue(file) && !sentFiles.contains(file) && otherFiles.values().stream().noneMatch(files -> files.contains(file));
    }

    /**
     * The files of the processes that are not current.
     */
    private final Map<GuestProcess, Collection<T>> otherFiles = new HashMap<>();

    /**
     * @return the files that the guest has open, in any process
     */
    public final Stream<T> getOpenFiles() {
        return Stream.concat(fdMap.values().stream(), otherFiles.values().stream().flatMap(Collection::stream));
    }

    /**
     * Called when another process is to be current than now, or when the current one makes a child, which has the same.
     *
     * @return gives the handler back what it has of the current process
     */
    public Runnable saveProcess(GuestProcess process) {
        Map<Integer, T> files = new HashMap<>(fdMap);
        BitSet closeOnExec = (BitSet) this.closeOnExec.clone();
        T workDir = this.workDir;
        int mask = this.mask;
        Map<Integer, byte[]> actions = new HashMap<>(sigMap);
        otherFiles.put(process, files.values());
        return () -> {
            otherFiles.remove(process);
            fdMap.clear();
            fdMap.putAll(files);
            this.closeOnExec.clear();
            this.closeOnExec.or(closeOnExec);
            this.workDir = workDir;
            this.mask = mask;
            sigMap.clear();
            sigMap.putAll(actions);
        };
    }

    /**
     * Called when a child is current for the first time, with what its parent has: takes away what it does not get.
     */
    public abstract void onForked(Emulator<?> emulator, GuestProcess parent, GuestProcess child);

    /**
     * Called when a child is about to end, which is current.
     */
    public void onProcessEnd(Emulator<?> emulator, GuestProcess child) {
        new ArrayList<>(fdMap.keySet()).forEach(this::removeFile);
    }

    /**
     * Called when a child of the current process has ended.
     */
    public abstract void onChildEnded(Emulator<?> emulator, GuestProcess child);

    /**
     * @return the signal that a kernel ends the process with for what has failed in it
     */
    public final int getSignal(Emulator<?> emulator, RuntimeException cause) {
        return cause instanceof GuestFaultException ? getSignals(emulator).getSignum((GuestFaultException) cause) : SIGKILL;
    }

    /**
     * The files that the guest has sent over a socket, and that nobody has received yet: each as often as it was sent.
     */
    private final List<T> sentFiles = new ArrayList<>();

    /**
     * Has files stay open that the guest sends over a socket, until each of them is received or dropped.
     */
    public final void keepFiles(List<T> files) {
        sentFiles.addAll(files);
    }

    /**
     * @return the new descriptor of a file that was sent
     */
    public final int receiveFile(T file) {
        sentFiles.remove(file);
        return addFileIO(file);
    }

    /**
     * Closes files that were sent, and that nobody receives any more, unless they are open elsewhere.
     */
    public final void dropFiles(List<T> files) {
        for (T file : files) {
            sentFiles.remove(file);
            releaseFile(file);
        }
    }

    /**
     * Gives the thread that runs the result of a system call, as the kernel of the platform does.
     *
     * @param result a negative number of {@link UnixEmulator} for an error, or -1 with the errno set already
     */
    public abstract void returnResult(Emulator<?> emulator, int result);

    protected boolean verbose;

    @Override
    public void setVerbose(boolean verbose) {
        this.verbose = verbose;
    }

    private FileListener fileListener;

    public void setFileListener(FileListener fileListener) {
        this.fileListener = fileListener;
    }

    @Override
    public boolean isVerbose() {
        return verbose;
    }

    private Breaker breaker;

    @Override
    public void setBreaker(Breaker breaker) {
        this.breaker = breaker;
    }

    protected final Breaker createBreaker(Emulator<?> emulator) {
        return breaker != null ? breaker : emulator.attach();
    }

    protected abstract AbstractSignals<?> getSignals(Emulator<?> emulator);

    /**
     * @return the one of {@link com.github.unidbg.thread.ThreadDispatcher#getTask(int)}
     */
    protected final Task getCurrentThread(Emulator<?> emulator) {
        Task task = emulator.get(Task.TASK_KEY);
        return getSignals(emulator).getThread(task.getId());
    }

    private HardwareBreakpoints hardwareBreakpoints;

    public final HardwareBreakpoints getHardwareBreakpoints(Emulator<?> emulator) {
        if (hardwareBreakpoints == null) {
            hardwareBreakpoints = new HardwareBreakpoints(emulator);
        }
        return hardwareBreakpoints;
    }

    @Override
    public final boolean raiseFault(Emulator<?> emulator, GuestFaultException fault) {
        if (fault instanceof WatchpointException) {
            ((WatchpointException) fault).undo(emulator.getBackend());
        }
        boolean denied = fault.getKind() == GuestFaultException.Kind.UNMAPPED && isReserved(emulator, fault.getAddress());
        return getSignals(emulator).raise(getCurrentThread(emulator), denied ? fault.toDenied() : fault);
    }

    /**
     * @return whether the guest has mapped the address without any memory in the backend, see {@link MemoryMap#reserved}
     */
    private static boolean isReserved(Emulator<?> emulator, long address) {
        for (MemoryMap map : emulator.getMemory().getMemoryMap()) {
            if (map.reserved && address >= map.base && address < map.base + map.size) {
                return true;
            }
        }
        return false;
    }

    /**
     * The program runs a breakpoint instruction, or one that has a breakpoint of the debugger. For its own the handler of
     * the guest runs, if it has one for the signal, else the debugger opens.
     *
     * @param instruction whether the program has a breakpoint instruction there
     */
    protected final void handleBreakpoint(Emulator<?> emulator, Backend backend, UnidbgPointer pc, int number, boolean instruction) {
        if (instruction) {
            GuestFaultException fault = new GuestFaultException("Breakpoint at " + pc + ": " + instruction(emulator, backend, pc),
                    null, GuestFaultException.Kind.BREAKPOINT, null, pc.peer);
            if (getSignals(emulator).handles(getCurrentThread(emulator), fault)) {
                backend.emu_stop();
                throw fault;
            }
            String reason = getCrashReason(emulator);
            if (reason != null) {
                log.warn("The guest traps at {}, and gives a reason: {}", pc, reason);
            }
        }
        createBreaker(emulator).brk(pc, number);
    }

    /**
     * @return what the libraries of the guest tell about its end, null for nothing
     */
    protected String getCrashReason(Emulator<?> emulator) {
        return null;
    }

    /**
     * Throws for an interrupt other than a system call: EXCP_UDEF, EXCP_DATA_ABORT, and any other that is not EXCP_SWI.
     */
    protected final void checkSyscall(Emulator<?> emulator, Backend backend, int intno, UnidbgPointer pc) {
        if (intno == ARMEmulator.EXCP_UDEF) {
            throw stopAt(emulator, backend, new GuestFaultException("Undefined instruction at " + pc + ": " + instruction(emulator, backend, pc),
                    null, GuestFaultException.Kind.UNDEFINED, null, pc.peer));
        }
        if (intno == ARMEmulator.EXCP_DATA_ABORT) {
            // The kernel reports an atomic instruction, which also writes, as a read too
            long address = emulator.is64Bit() ? UnalignedExclusive.getAddress64(backend, pc) : UnalignedExclusive.getAddress32(backend, pc);
            throw stopAt(emulator, backend, new GuestFaultException("Data abort at " + pc + ": " + instruction(emulator, backend, pc),
                    null, GuestFaultException.Kind.UNALIGNED, EventMemHook.UnmappedType.Read, address));
        }
        if (intno != ARMEmulator.EXCP_SWI) {
            throw new BackendException("intno=" + intno);
        }
    }

    /**
     * Unicorn reports an instruction it does not decode, or one that traps, as EXCP_UDEF, and an exclusive access that is
     * not aligned as EXCP_DATA_ABORT, where it runs others that are not. The pc is at the instruction, and resuming would
     * raise it again: the run stops, for a handler of the guest or after the debugger.
     */
    private GuestFaultException stopAt(Emulator<?> emulator, Backend backend, GuestFaultException fault) {
        if (!getSignals(emulator).handles(getCurrentThread(emulator), fault)) {
            createBreaker(emulator).debug(fault.getMessage());
        }
        backend.emu_stop();
        return fault;
    }

    private static String instruction(Emulator<?> emulator, Backend backend, UnidbgPointer pc) {
        if (emulator.is64Bit()) {
            return String.format("%08x", pc.getInt(0));
        } else if (ARM.isThumb(backend)) {
            int first = pc.getShort(0) & 0xffff;
            return first >= 0xe800 ? String.format("%04x %04x (thumb)", first, pc.getShort(2) & 0xffff) : String.format("%04x (thumb)", first);
        } else {
            return String.format("%08x (arm)", pc.getInt(0));
        }
    }

    protected int getMinFd() {
        return getFreeFd(0);
    }

    /**
     * @return the first descriptor from minFd on that is free
     */
    protected final int getFreeFd(int minFd) {
        int fd = minFd;
        while (fdMap.containsKey(fd)) {
            fd++;
        }
        return fd;
    }

    @Override
    public int addFileIO(T io) {
        int fd = getMinFd();
        fdMap.put(fd, io);
        return fd;
    }

    @Override
    public void addIOResolver(IOResolver<T> resolver) {
        if (!resolvers.contains(resolver)) {
            resolvers.add(0, resolver);
        }
    }

    /**
     * @return the process that has the path in its directory in /proc, null for none and for the current one
     */
    protected static GuestProcess findOtherProcess(Emulator<?> emulator, String path) {
        if (!path.startsWith("/proc/")) {
            return null;
        }
        GuestProcesses processes = emulator.getThreadDispatcher().getProcesses();
        return processes.getRunning().stream().filter(process -> process != processes.getCurrent() && (path + "/").startsWith("/proc/" + process.getPid() + "/")).findFirst().orElse(null);
    }

    protected final FileResult<T> resolve(Emulator<T> emulator, String pathname, int oflags) {
        if (pathname.isEmpty()) {
            return FileResult.failed(UnixEmulator.ENOENT);
        }

        GuestProcess other = findOtherProcess(emulator, pathname);
        if (other != null) {
            return emulator.getThreadDispatcher().getProcesses().ask(other, () -> resolve(emulator, pathname, oflags));
        }

        FileResult<T> failResult = null;
        for (IOResolver<T> resolver : resolvers) {
            FileResult<T> result = resolver.resolve(emulator, pathname, oflags);
            if (result != null && result.isSuccess()) {
                return result;
            } else if (result != null) {
                if (failResult == null || !failResult.isFallback()) {
                    failResult = result;
                }
            }
        }
        if (failResult != null && !failResult.isFallback()) {
            return failResult;
        }

        FileResult<T> result = emulator.getFileSystem().open(pathname, oflags);
        if (result != null && result.isSuccess()) {
            return result;
        }
        String target = null;
        if (result != null && result.errno == UnixEmulator.ENOENT) {
            target = emulator.getFileSystem().followLinks(pathname);
            if (target == null) {
                target = readSystemLink(emulator, pathname);
            }
        }
        if (target != null) {
            return resolve(emulator, target, oflags); // a resolver may have it
        }
        if (failResult == null) {
            failResult = result;
        }

        Family family = emulator.getFamily();
        if (pathname.endsWith(family.getLibraryExtension())) {
            for (Module module : emulator.getMemory().getLoadedModules()) {
                for (MemRegion memRegion : module.getRegions()) {
                    if (pathname.equals(memRegion.getName())) {
                        try {
                            return FileResult.success(createByteArrayFileIO(pathname, oflags, memRegion.readLibrary()));
                        } catch (IOException e) {
                            throw new IllegalStateException(e);
                        }
                    }
                }
            }
        }

        if (failResult != null && failResult.isFallback()) {
            return pathname.endsWith("/") && !isDirectory(failResult.io) ? FileResult.failed(UnixEmulator.ENOTDIR) : FileResult.success(failResult.io);
        }

        String name = pathname.endsWith("/") ? pathname.substring(0, pathname.length() - 1) : pathname;
        if (("/proc/" + emulator.getPid() + "/fd").equals(name) || "/proc/self/fd".equals(name)) {
            return createFdDir(oflags, pathname);
        }
        if (("/proc/" + emulator.getPid() + "/task").equals(name) || "/proc/self/task".equals(name)) {
            return createTaskDir(emulator, oflags, pathname);
        }
        if (name.startsWith("/proc/" + emulator.getPid() + "/fd/") || name.startsWith("/proc/self/fd/")) {
            int fd = Integer.parseInt(name.substring(name.lastIndexOf("/") + 1));
            T file = fdMap.get(fd);
            if (file != null) {
                return FileResult.success(reopen(file, oflags));
            }
        }
        
        return failResult;
    }

    /**
     * The guest opens what a descriptor has, by its path in /proc/self/fd.
     */
    protected T reopen(T file, int oflags) {
        return file;
    }

    /**
     * For a call that takes a path and does not open it: finds a device as well.
     */
    public final FileResult<T> lookup(Emulator<T> emulator, String path) {
        FileResult<T> result = resolve(emulator, path, O_RDONLY);
        if (result != null && result.isSuccess()) {
            return result;
        }
        T device = createDriverFileIO(emulator, O_RDONLY, path);
        if (device != null) {
            return FileResult.success(device);
        }
        return result == null ? FileResult.failed(UnixEmulator.ENOENT) : result;
    }

    /**
     * @param follow whether a symbolic link at the end of the path is followed
     */
    public final FileResult<T> lookup(Emulator<T> emulator, String path, boolean follow) {
        T link = follow ? null : emulator.getFileSystem().getLink(path);
        return link == null ? lookup(emulator, path) : FileResult.success(link);
    }

    /**
     * @return where a link leads to that the kernel has and not the file system, null for any other path
     */
    protected String readSystemLink(Emulator<T> emulator, String path) {
        return null;
    }

    /**
     * @return the path without the links on the way that the kernel has and not the file system
     */
    protected String followSystemLinks(Emulator<T> emulator, String path) {
        return path;
    }

    /**
     * The working directory, null for the root directory that a process begins in. A path that is not absolute stays as it is
     * then, as a resolver may know it so.
     */
    protected T workDir;

    protected abstract boolean isDirectory(T file);

    /**
     * @param dirfd where a path begins that is not absolute: a descriptor, or atCwd for the working directory
     * @param atCwd the AT_FDCWD of the system
     * @return the path, or null with errno set
     */
    protected final String getPath(Emulator<T> emulator, int dirfd, int atCwd, Pointer pathname) {
        if (pathname == null) {
            emulator.getMemory().setErrno(UnixEmulator.EFAULT);
            return null;
        }
        String path = pathname.getString(0);
        if (dirfd == atCwd || path.startsWith("/")) {
            return getPath(emulator, path);
        }
        T dir = fdMap.get(dirfd);
        if (dir == null || !isDirectory(dir)) {
            emulator.getMemory().setErrno(dir == null ? UnixEmulator.EBADF : UnixEmulator.ENOTDIR);
            return null;
        }
        return path.isEmpty() ? path : emulator.getFileSystem().normalize(emulator.getFileSystem().getPath(dir) + "/" + path);
    }

    /**
     * @param path as the guest gives it, which begins at the working directory when it is not absolute
     */
    public final String getPath(Emulator<T> emulator, String path) {
        boolean relative = workDir != null && !path.isEmpty() && !path.startsWith("/");
        return emulator.getFileSystem().normalize(followSystemLinks(emulator, relative ? getWorkPath(emulator) + "/" + path : path));
    }

    /**
     * @param result of the path or the descriptor
     * @return 0 or a negative errno
     */
    protected final int chdir(Emulator<T> emulator, FileResult<T> result) {
        if (!result.isSuccess()) {
            return -result.errno;
        }
        if (!isDirectory(result.io)) {
            return -UnixEmulator.ENOTDIR;
        }
        workDir = result.io;
        log.debug("chdir path={}", getWorkPath(emulator));
        return 0;
    }

    /**
     * @return the path of the working directory
     */
    protected final String getWorkPath(Emulator<T> emulator) {
        return workDir == null ? "/" : emulator.getFileSystem().getPath(workDir);
    }

    protected FileResult<T> createTaskDir(Emulator<T> emulator, int oflags, String pathname) {
        throw new UnsupportedOperationException(pathname);
    }

    protected FileResult<T> createFdDir(int oflags, String pathname) {
        throw new UnsupportedOperationException(pathname);
    }

    protected abstract T createByteArrayFileIO(String pathname, int oflags, byte[] data);

    protected long currentTimeMillis() {
        return System.currentTimeMillis();
    }

    protected int gettimeofday(Emulator<?> emulator, Pointer tv, Pointer tz) {
        int size = emulator.getPointerSize() * 2; // of the timeval
        if (log.isDebugEnabled()) {
            log.debug("gettimeofday tv={}, tz={}", tv, tz);
        }

        if (log.isDebugEnabled()) {
            byte[] before = tv.getByteArray(0, size);
            Inspector.inspect(before, "gettimeofday tv=" + tv);
        }
        if (tz != null && log.isDebugEnabled()) {
            byte[] before = tz.getByteArray(0, 8);
            Inspector.inspect(before, "gettimeofday tz");
        }

        long currentTimeMillis = currentTimeMillis();
        long tv_sec = currentTimeMillis / 1000;
        long tv_usec = (currentTimeMillis % 1000) * 1000;
        if (emulator.is64Bit()) {
            TimeVal64 timeVal = new TimeVal64(tv);
            timeVal.tv_sec = tv_sec;
            timeVal.tv_usec = tv_usec;
            timeVal.pack();
        } else {
            TimeVal32 timeVal = new TimeVal32(tv);
            timeVal.tv_sec = (int) tv_sec;
            timeVal.tv_usec = (int) tv_usec;
            timeVal.pack();
        }

        if (tz != null) {
            Calendar calendar = Calendar.getInstance();
            int tz_minuteswest = -(calendar.get(Calendar.ZONE_OFFSET) + calendar.get(Calendar.DST_OFFSET)) / (60 * 1000);
            TimeZone timeZone = new TimeZone(tz);
            timeZone.tz_minuteswest = tz_minuteswest;
            timeZone.tz_dsttime = 0;
            timeZone.pack();
        }

        if (log.isDebugEnabled()) {
            byte[] after = tv.getByteArray(0, size);
            Inspector.inspect(after, "gettimeofday tv after tv_sec=" + tv_sec + ", tv_usec=" + tv_usec + ", tv=" + tv);
        }
        if (tz != null && log.isDebugEnabled()) {
            byte[] after = tz.getByteArray(0, 8);
            Inspector.inspect(after, "gettimeofday tz after");
        }
        return 0;
    }

    protected int sigprocmask(Emulator<?> emulator, int how, Pointer set, Pointer oldset) {
        if (log.isDebugEnabled()) {
            log.debug("sigprocmask how={}, set={}, oldset={}", how, set, oldset);
        }
        emulator.getMemory().setErrno(UnixEmulator.EINVAL);
        return -1;
    }

    protected int read(Emulator<?> emulator, int fd, Pointer buffer, int count) {
        if (log.isDebugEnabled()) {
            log.debug("read fd={}, buffer={}, count={}, from={}", fd, buffer, count, emulator.getContext().getLRPointer());
        }

        FileIO file = fdMap.get(fd);
        if (file == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        return read(emulator, file, buffer, count);
    }

    /**
     * For a call that has waited: its descriptor may belong to another file by then.
     */
    protected final int read(Emulator<?> emulator, FileIO file, Pointer buffer, int count) {
        sharedMappings.writeToFile(emulator, file);
        int read = file.read(emulator.getBackend(), buffer, count);
        if (verbose && !file.isStdIO()) {
            System.out.printf("Read %d bytes from '%s'%n", read, file);
        }
        if (fileListener != null) {
            byte[] bytes;
            if (read <= 0) {
                bytes = new byte[0];
            } else {
                bytes = buffer.getByteArray(0, read);
            }
            fileListener.onRead(emulator, String.valueOf(file), bytes);
        }
        return read;
    }

    protected int pread(Emulator<?> emulator, int fd, Pointer buffer, int count, long offset) {
        if (log.isDebugEnabled()) {
            log.debug("pread fd={}, buffer={}, count={}, offset={}, from={}", fd, buffer, count, offset, emulator.getContext().getLRPointer());
        }

        FileIO file = fdMap.get(fd);
        if (file == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        return offset < 0 ? -UnixEmulator.EINVAL : pread(emulator, file, buffer, count, offset);
    }

    public final int pread(Emulator<?> emulator, FileIO file, Pointer buffer, int count, long offset) {
        sharedMappings.writeToFile(emulator, file);
        int read = file.pread(emulator.getBackend(), buffer, count, offset);
        if (verbose) {
            System.out.printf("PRead %d bytes with offset %d from '%s'%n", read, offset, file);
        }
        return read;
    }

    private final SharedMappings sharedMappings = new SharedMappings();

    public final SharedMappings getSharedMappings() {
        return sharedMappings;
    }

    public final int close(Emulator<?> emulator, int fd) {
        FileIO file = removeFile(fd);
        if (file != null) {
            if (verbose) {
                System.out.printf("File closed '%s' from %s%n", file, emulator.getContext().getLRPointer());
            }
            if (fileListener != null) {
                fileListener.onClose(emulator, file);
            }
            return 0;
        } else {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
    }

    /**
     * @return 0, or the errno of why the guest cannot open what the path leads to
     */
    protected int checkOpen(Emulator<T> emulator, T file, int oflags) {
        return 0;
    }

    @Override
    public final int open(Emulator<T> emulator, String pathname, int oflags) {
        int minFd = this.getMinFd();

        FileResult<T> resolveResult = resolve(emulator, pathname, oflags);
        int refused = resolveResult != null && resolveResult.isSuccess() ? checkOpen(emulator, resolveResult.io, oflags) : 0;
        if (refused != 0) {
            resolveResult = FileResult.failed(refused);
        }
        if (resolveResult != null && resolveResult.isSuccess()) {
            resolveResult.io.onOpen(emulator);
            this.fdMap.put(minFd, resolveResult.io);
            if (verbose) {
                System.out.printf("File opened '%s' with oflags=0x%x from %s%n", resolveResult.io, oflags, emulator.getContext().getLRPointer());
            }
            if (fileListener != null) {
                fileListener.onOpenSuccess(emulator, pathname, resolveResult.io);
            }
            return minFd;
        }

        T driverIO = createDriverFileIO(emulator, oflags, pathname);
        if (driverIO != null) {
            this.fdMap.put(minFd, driverIO);
            if (verbose) {
                System.out.printf("File opened '%s' with oflags=0x%x from %s%n", driverIO, oflags, emulator.getContext().getLRPointer());
            }
            if (fileListener != null) {
                fileListener.onOpenSuccess(emulator, pathname, driverIO);
            }
            return minFd;
        }

        FileResult<T> result = null;
        if (resolveResult != null) {
            result = resolveResult;
        }
        int errno = result != null ? result.errno : UnixEmulator.ENOENT;
        emulator.getMemory().setErrno(errno);
        if (verbose) {
            System.out.printf("File opened '%s' with oflags=0x%x errno is %d from %s%n", pathname, oflags, errno, emulator.getContext().getLRPointer());
        }
        return -1;
    }

    /**
     * The permission bits that a file does not get when the guest makes it.
     */
    private int mask = 022;

    /**
     * @return the permission bits of a file that the guest makes with the mode
     */
    public final int applyMask(int mode) {
        return mode & ~mask;
    }

    protected final void setMask(int mask) {
        this.mask = mask;
    }

    protected final int umask(Emulator<?> emulator) {
        int old = this.mask;
        this.mask = emulator.getContext().getIntArg(0) & 0777;
        log.debug("umask mask=0{}, old=0{}", Integer.toOctalString(mask), Integer.toOctalString(old));
        return old;
    }

    protected abstract T createDriverFileIO(Emulator<?> emulator, int oflags, String pathname);

    private static final int F_GETFD = 1; /* get file descriptor flags */
    private static final int F_SETFD = 2; /* set file descriptor flags */
    protected static final int FD_CLOEXEC = 1;

    protected int fcntl(Emulator<?> emulator, int fd, int cmd, long arg) {
        if (log.isDebugEnabled()) {
            log.debug("fcntl fd={}, cmd={}, arg={}", fd, cmd, arg);
        }

        FileIO file = fdMap.get(fd);
        if (file == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        if (cmd == F_GETFD) {
            return isCloseOnExec(fd) ? FD_CLOEXEC : 0;
        }
        if (cmd == F_SETFD) {
            setCloseOnExec(fd, (arg & FD_CLOEXEC) != 0);
            return 0;
        }
        return file.fcntl(emulator, cmd, arg);
    }

    protected static int parseProcFd(String path, int pid) {
        String prefix;
        if (path.startsWith("/proc/self/fd/")) {
            prefix = "/proc/self/fd/";
        } else if (path.startsWith("/proc/" + pid + "/fd/")) {
            prefix = "/proc/" + pid + "/fd/";
        } else {
            return -1;
        }
        String fd = path.substring(prefix.length());
        if (fd.isEmpty() || fd.indexOf('/') >= 0) {
            return -1;
        }
        try {
            return Integer.parseInt(fd);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private final Map<Integer, byte[]> sigMap = new HashMap<>();

    private static final int SIGHUP = 1;
    private static final int SIGINT = 2;
    private static final int SIGQUIT = 3;
    private static final int SIGILL = 4;
    private static final int SIGTRAP = 5; /* Trace trap (POSIX).  */
    private static final int SIGABRT = 6;
    protected static final int SIGBUS = 7; /* BUS error (4.2 BSD).  */
    private static final int SIGFPE = 8; /* Floating-point exception (ANSI).  */
    private static final int SIGKILL = 9;
    private static final int SIGUSR1 = 10;
    private static final int SIGSEGV = 11;
    private static final int SIGUSR2 = 12;
    private static final int SIGPIPE = 13;
    private static final int SIGALRM = 14;
    private static final int SIGTERM = 15;
    protected static final int SIGCHLD = 17;
    private static final int SIGCONT = 18;
    private static final int SIGTSTP = 20;
    private static final int SIGTTIN = 21;
    private static final int SIGTTOU = 22;
    private static final int SIGWINCH = 28;
    private static final int SIGSYS = 31; /* Bad system call.  */
    private static final int SIGRTMIN = 32;

    protected int sigaction(Emulator<?> emulator, int signum, Pointer act, Pointer oldact) {
        final int ACT_SIZE = 16;
        return sigaction(emulator, signum, act, oldact, ACT_SIZE);
    }

    protected final int sigaction(Emulator<?> emulator, int signum, Pointer act, Pointer oldact, int sizeOfSigAction) {
        String prefix = "Unknown";
        if (signum > 32) {
            signum -= 32;
            prefix = "Real-time";
        }
        if (log.isDebugEnabled()) {
            log.debug("sigaction signum={}, act={}, oldact={}, prefix={}", signum, act, oldact, prefix);
        }

        if (oldact != null) {
            byte[] lastAct = sigMap.get(signum);
            byte[] data = lastAct == null ? new byte[sizeOfSigAction] : lastAct;
            oldact.write(0, data, 0, data.length);
        }

        switch (signum) {
            case SIGHUP:
            case SIGINT:
            case SIGQUIT:
            case SIGILL:
            case SIGTRAP:
            case SIGABRT:
            case SIGBUS:
            case SIGFPE:
            case SIGUSR1:
            case SIGSEGV:
            case SIGUSR2:
            case SIGPIPE:
            case SIGALRM:
            case SIGTERM:
            case SIGCHLD:
            case SIGCONT:
            case SIGTSTP:
            case SIGTTIN:
            case SIGTTOU:
            case SIGWINCH:
            case SIGSYS:
            case SIGRTMIN:
                if (act != null) {
                    sigMap.put(signum, act.getByteArray(0, sizeOfSigAction));
                }
                return 0;
        }

        createBreaker(emulator).debug("Unsupported sigaction signum=" + signum);
        throw new UnsupportedOperationException("signum=" + signum);
    }

    protected final int bind(Emulator<?> emulator, int sockfd, Pointer addr, int addrlen) {
        if (log.isDebugEnabled()) {
            byte[] data = addr.getByteArray(0, addrlen);
            Inspector.inspect(data, "bind sockfd=" + sockfd + ", addr=" + addr + ", addrlen=" + addrlen);
        }

        FileIO file = fdMap.get(sockfd);
        if (file == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        return file.bind(addr, addrlen);
    }

    protected final int listen(Emulator<?> emulator, int sockfd, int backlog) {
        if (log.isDebugEnabled()) {
            log.debug("listen sockfd={}, backlog={}", sockfd, backlog);
        }

        FileIO file = fdMap.get(sockfd);
        if (file == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        return file.listen(backlog);
    }

    protected final int connect(Emulator<?> emulator, int sockfd, Pointer addr, int addrlen) {
        if (log.isDebugEnabled()) {
            byte[] data = addr.getByteArray(0, addrlen);
            Inspector.inspect(data, "connect sockfd=" + sockfd + ", addr=" + addr + ", addrlen=" + addrlen);
        }

        FileIO file = fdMap.get(sockfd);
        if (file == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        return connect(emulator, file, addr, addrlen);
    }

    protected int connect(Emulator<?> emulator, FileIO file, Pointer addr, int addrlen) {
        return file.connect(addr, addrlen);
    }

    protected final int sendto(Emulator<?> emulator, int sockfd, Pointer buf, int len, int flags, Pointer dest_addr, int addrlen) {
        byte[] data = buf.getByteArray(0, len);
        if (log.isDebugEnabled()) {
            Inspector.inspect(data, "sendto sockfd=" + sockfd + ", buf=" + buf + ", flags=" + flags + ", dest_addr=" + dest_addr + ", addrlen=" + addrlen);
        }
        FileIO file = fdMap.get(sockfd);
        if (file == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        return sendto(emulator, file, data, flags, dest_addr, addrlen);
    }

    protected int sendto(Emulator<?> emulator, FileIO file, byte[] data, int flags, Pointer dest_addr, int addrlen) {
        return file.sendto(data, flags, dest_addr, addrlen);
    }

    protected int write(Emulator<?> emulator, int fd, Pointer buffer, int count) {
        byte[] data = buffer.getByteArray(0, count);
        if (log.isDebugEnabled()) {
            Inspector.inspect(data, "write fd=" + fd + ", buffer=" + buffer + ", count=" + count);
        }

        FileIO file = fdMap.get(fd);
        if (file == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        return write(emulator, file, data);
    }

    protected int write(Emulator<?> emulator, FileIO file, byte[] data) {
        int written = file.write(data);
        onWritten(emulator, file, data, written);
        return written;
    }

    protected final int pwrite(Emulator<?> emulator, int fd, Pointer buffer, int count, long offset) {
        if (log.isDebugEnabled()) {
            log.debug("pwrite fd={}, buffer={}, count={}, offset={}, from={}", fd, buffer, count, offset, emulator.getContext().getLRPointer());
        }

        FileIO file = fdMap.get(fd);
        if (file == null) {
            emulator.getMemory().setErrno(UnixEmulator.EBADF);
            return -1;
        }
        if (offset < 0) {
            return -UnixEmulator.EINVAL;
        }
        return pwrite(emulator, file, buffer.getByteArray(0, count), offset);
    }

    protected int pwrite(Emulator<?> emulator, FileIO file, byte[] data, long offset) {
        int written = file.pwrite(data, offset);
        onWritten(emulator, file, data, written);
        return written;
    }

    protected final int ftruncate(Emulator<?> emulator, int fd, long length) {
        if (log.isDebugEnabled()) {
            log.debug("ftruncate fd={}, length={}, from={}", fd, length, emulator.getContext().getLRPointer());
        }
        FileIO file = fdMap.get(fd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        return length < 0 ? -UnixEmulator.EINVAL : ftruncate(emulator, file, length);
    }

    protected int ftruncate(Emulator<?> emulator, FileIO file, long length) {
        return file.ftruncate(length);
    }

    protected final int truncate(Emulator<T> emulator, String path, long length) {
        if (log.isDebugEnabled()) {
            log.debug("truncate path={}, length={}", path, length);
        }
        int fd = open(emulator, path, O_WRONLY);
        if (fd == -1) {
            return -emulator.getMemory().getLastErrno();
        }
        int ret = ftruncate(emulator, fd, length);
        closeUnused(fdMap.remove(fd)); // of which the guest does not know
        return ret;
    }

    /**
     * Prints the result of a write when this is verbose, and tells the listener.
     */
    protected final void onWritten(Emulator<?> emulator, FileIO file, byte[] data, int written) {
        if (verbose && !file.isStdIO()) {
            System.out.printf("Write %d bytes to '%s'%n", written, file);
        }
        if (fileListener != null) {
            byte[] bytes;
            if (written <= 0) {
                bytes = new byte[0];
            } else {
                bytes = Arrays.copyOf(data, written);
            }
            fileListener.onWrite(emulator, String.valueOf(file), bytes);
        }
    }

    protected int getrandom(Pointer buf, int bufSize, int flags) {
        Random random = new Random();
        byte[] bytes = new byte[bufSize];
        random.nextBytes(bytes);
        buf.write(0, bytes, 0, bytes.length);
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(bytes, "getrandom buf=" + buf + ", bufSize=" + bufSize + ", flags=0x" + Integer.toHexString(flags)));
        }
        return bufSize;
    }

    @SuppressWarnings("unused")
    protected boolean handleSyscall(Emulator<?> emulator, int NR) {
        return false;
    }

    /**
     * The system calls by their names that are not in the switch of an architecture: they take the same arguments on each.
     */
    protected final Map<String, Syscall> syscalls = new HashMap<>();

    /**
     * @return null for a number that the kernel does not have
     */
    protected abstract String getSyscallName(Emulator<?> emulator, int NR);

    /**
     * Gives the guest what one of {@link #syscalls} returns.
     */
    protected abstract void returnResult(Emulator<?> emulator, int NR, long result);

    /**
     * Handles a system call that is not in the switch: a subclass may, else it is one of {@link #syscalls}.
     */
    protected final boolean handleOtherSyscall(Emulator<?> emulator, int NR) {
        if (handleUnknownSyscall(emulator, NR)) {
            return true;
        }
        String name = getSyscallName(emulator, NR);
        Syscall syscall = syscalls.get(name);
        if (syscall == null) {
            return false;
        }
        long result = syscall.call(emulator, new Arguments(emulator));
        if (log.isDebugEnabled()) {
            log.debug("{} returns {}, LR={}", name, result, emulator.getContext().getLRPointer());
        }
        returnResult(emulator, NR, result);
        return true;
    }

    /**
     * The guest gave the call a pointer to nothing, by which some find out whether there is memory at an address.
     */
    protected final void returnBadAddress(Emulator<?> emulator, int NR, MemoryAccessException e) {
        returnBadAddress(emulator, getSyscallName(emulator, NR) + " (" + NR + ")", e);
    }

    /**
     * @param call for the log
     */
    public final void returnBadAddress(Emulator<?> emulator, Object call, MemoryAccessException e) {
        log.warn("The system call {} fails with EFAULT for a pointer to no memory: LR={}", call, emulator.getContext().getLRPointer(), e);
        returnResult(emulator, -UnixEmulator.EFAULT);
    }

    /**
     * The guest goes on as with a kernel that does not have the call.
     */
    protected final void returnNotImplemented(Emulator<?> emulator, int NR) {
        Arguments arguments = new Arguments(emulator);
        log.warn("The system call {} is not implemented and fails with ENOSYS: NR={}, arguments=[{}], LR={}", getSyscallName(emulator, NR), NR,
                IntStream.range(0, 6).mapToObj(i -> "0x" + Long.toHexString(arguments.getLong(i))).collect(Collectors.joining(", ")), emulator.getContext().getLRPointer());
        returnResult(emulator, -UnixEmulator.ENOSYS);
    }

    /**
     * handle unknown syscall
     * @param NR syscall number
     */
    protected boolean handleUnknownSyscall(Emulator<?> emulator, int NR) {
        return false;
    }

    @Override
    public void serialize(DataOutput out) {
        throw new UnsupportedOperationException();
    }

    @Override
    public void onAttach(UnHook unHook) {
    }

    @Override
    public void detach() {
        throw new UnsupportedOperationException();
    }

    @Override
    public void destroy() {
        sharedMappings.close();
        Set<FileIO> files = getOpenFiles().collect(Collectors.toSet());
        files.addAll(sentFiles);
        files.forEach(FileIO::close);
    }

    @Override
    public MainTask createSignalHandlerTask(Emulator<?> emulator, int sig) {
        return null;
    }
}
