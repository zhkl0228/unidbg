package com.github.unidbg.ios;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.Cpsr;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.DarwinFileSystem;
import com.github.unidbg.file.ios.DarwinInode;
import com.github.unidbg.file.ios.DarwinVolume;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.file.ios.RegularFileIO;
import com.github.unidbg.ios.file.DirectoryFileIO;
import com.github.unidbg.ios.file.LocalSocket;
import com.github.unidbg.ios.file.PipedFileIO;
import com.github.unidbg.ios.file.ReceiveWaiter;
import com.github.unidbg.ios.file.SimpleFileIO;
import com.github.unidbg.ios.file.SocketIO;
import com.github.unidbg.ios.kevent.KQueue;
import com.github.unidbg.ios.mach.DynamicStore;
import com.github.unidbg.ios.mach.Mach;
import com.github.unidbg.ios.mach.MachMessage;
import com.github.unidbg.ios.mach.MachMessenger;
import com.github.unidbg.ios.mach.MachPort;
import com.github.unidbg.ios.mach.NotificationCenter;
import com.github.unidbg.ios.mach.PortSpace;
import com.github.unidbg.ios.mach.SemaphorePort;
import com.github.unidbg.ios.mach.ThreadPort;
import com.github.unidbg.ios.security.SecurityService;
import com.github.unidbg.ios.signal.SigAction;
import com.github.unidbg.ios.signal.Signals;
import com.github.unidbg.ios.struct.VMStatistics;
import com.github.unidbg.ios.struct.kernel.HostStatisticsReply;
import com.github.unidbg.ios.struct.kernel.HostStatisticsRequest;
import com.github.unidbg.ios.struct.kernel.MachMsgHeader;
import com.github.unidbg.ios.struct.kernel.MigReply;
import com.github.unidbg.ios.struct.kernel.Pthread;
import com.github.unidbg.ios.struct.kernel.StatFS;
import com.github.unidbg.ios.struct.kernel.VprocMigLookupReply;
import com.github.unidbg.ios.struct.kernel.VprocMigLookupRequest;
import com.github.unidbg.ios.thread.BsdThread;
import com.github.unidbg.ios.thread.LockWaiter;
import com.github.unidbg.ios.thread.SignalWaiter;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.pointer.UnidbgStructure;
import com.github.unidbg.signal.UnixSigSet;
import com.github.unidbg.spi.SyscallHandler;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadContextSwitchException;
import com.github.unidbg.thread.ThreadTask;
import com.github.unidbg.unix.BlockingSyscallHandler;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.LimitedFileIO;
import com.github.unidbg.unix.struct.TimeSpec;
import com.github.unidbg.unix.thread.MaskedPollWaiter;
import com.github.unidbg.unix.thread.PollWaiter;
import com.github.unidbg.unix.thread.WriteWaiter;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.apache.commons.io.FilenameUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.ArmConst;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.IntBinaryOperator;
import java.util.function.IntSupplier;
import java.util.function.IntUnaryOperator;
import java.util.function.ToIntFunction;

public abstract class DarwinSyscallHandler extends BlockingSyscallHandler<DarwinFileIO> implements SyscallHandler<DarwinFileIO>, DarwinSyscall  {

    private static final Logger log = LoggerFactory.getLogger(DarwinSyscallHandler.class);

    final long bootTime = System.currentTimeMillis();

    /**
     * sysctl hw.machine
     */
    protected String getHwMachine() {
        return "iPhone6,2";
    }

    /**
     * sysctl hw.model
     */
    protected String getHwModel() {
        return "N53AP";
    }

    /**
     * sysctl hw.ncpu
     */
    protected int getHwNcpu() {
        return 2;
    }

    /**
     * The entitlements of the process, which decide what the system lets it do: those that the executable is signed with. An
     * executable that is not signed has none, and neither has the process when only a library is loaded.
     *
     * @return the property list, or null for none
     */
    protected byte[] getEntitlements(Emulator<?> emulator) {
        return ((MachOLoader) emulator.getMemory()).executableModule.getEntitlements();
    }

    /**
     * Whether the process is in a sandbox, which denies it every operation that it asks about, as an app is. Programs of the system
     * can be outside of one.
     */
    protected boolean isSandboxed() {
        return true;
    }

    /**
     * sysctl kern.boottime
     */
    protected abstract void fillKernelBootTime(Pointer buffer);

    private long clockMillis, clockNanos; // the last time of currentTimeMillis, and when it was that first

    /**
     * @return the time of day, which has no microseconds in Java 8 and still goes on within a millisecond
     */
    final long currentTimeMicros() {
        long millis = currentTimeMillis();
        long nanos = System.nanoTime();
        if (millis != clockMillis) {
            clockMillis = millis;
            clockNanos = nanos;
        }
        return TimeUnit.MILLISECONDS.toMicros(millis) + Math.min(999, TimeUnit.NANOSECONDS.toMicros(nanos - clockNanos));
    }

    protected final void exit(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int status = context.getIntArg(0);
        if (status != 0 || LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
            emulator.attach().debug("exit status=" + status);
        }
        System.exit(status);
    }

    protected final int getppid() {
        log.debug("getppid");
        return LAUNCHD_PID;
    }

    protected int fork(Emulator<?> emulator) {
        log.info("fork");
        setCarry(emulator);
        return DarwinSyscall.ENOSYS;
    }

    /**
     * Tells that the call failed and returns the errno.
     */
    private static void setCarry(Emulator<?> emulator) {
        if (emulator.is64Bit()) {
            Cpsr.getArm64(emulator.getBackend()).setCarry(true);
        } else {
            Cpsr.getArm(emulator.getBackend()).setCarry(true);
        }
    }

    /**
     * @param ret 0 or the negative errno, as a {@link com.github.unidbg.file.FileSystem} gives it
     */
    private static int toResult(Emulator<?> emulator, String call, int ret) {
        if (ret == 0) {
            log.debug(call);
        } else {
            log.info("{}, ret={}", call, ret);
            setCarry(emulator);
        }
        return -ret;
    }

    @Override
    public final void returnResult(Emulator<?> emulator, int result) {
        if (result < -1) {
            setCarry(emulator);
            result = DarwinErrno.fromLinux(-result);
        }
        emulator.getBackend().reg_write(emulator.is32Bit() ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0, result);
    }

    @Override
    protected final int getNonBlockFlag() {
        return IOConstants.O_NONBLOCK;
    }

    @Override
    protected final int getDupCloexecCommand() {
        return DarwinFileIO.F_DUPFD_CLOEXEC;
    }

    @Override
    protected final int getDontWaitFlag() {
        return SocketIO.MSG_DONTWAIT;
    }

    @Override
    protected final boolean raisesPipeSignal(int flags) {
        return (flags & SocketIO.MSG_NOSIGNAL) == 0;
    }

    /**
     * One for the process: its handler can run on another thread.
     */
    @Override
    protected final boolean raisePipeSignal(Emulator<?> emulator, Task thread) {
        return sendToProcess(emulator, Signals.SIGPIPE);
    }

    /**
     * One of nothing does not, except that it takes a message.
     */
    @Override
    protected final boolean waitsToRead(DarwinFileIO file, int count) {
        return count > 0 || file.isSocket() && ((SocketIO) file).hasMessages();
    }

    /**
     * The files that the guest has sent over a socket, and that nobody has received yet: each as often as it was sent.
     */
    private final List<DarwinFileIO> sentFiles = new ArrayList<>();

    @Override
    protected final boolean isOpenElsewhere(DarwinFileIO file) {
        return sentFiles.contains(file);
    }

    /**
     * Has files stay open that the guest sends over a socket, until each of them is received or dropped.
     */
    public final void keepFiles(List<DarwinFileIO> files) {
        sentFiles.addAll(files);
    }

    /**
     * @return the new descriptor of a file that was sent
     */
    public final int receiveFile(DarwinFileIO file) {
        sentFiles.remove(file);
        return addFileIO(file);
    }

    /**
     * Closes files that were sent, and that nobody receives any more, unless they are open elsewhere.
     */
    public final void dropFiles(List<DarwinFileIO> files) {
        for (DarwinFileIO file : files) {
            sentFiles.remove(file);
            closeUnused(file);
        }
    }

    @Override
    protected final int receive(Emulator<?> emulator, DarwinFileIO file, Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        SocketIO socket = (SocketIO) file;
        return receive(emulator, socket, len, flags,
                offset -> socket.receiveMessage(offset == 0 ? buf : buf.share(offset), len - offset, flags, src_addr, addrlen),
                size -> Math.min(size, len));
    }

    /**
     * @param call receives behind as many bytes as it gets, and gives the size
     * @param onEnd gets the size of all that was received, or a negative errno, and gives what the call of the guest returns
     */
    protected final int receive(Emulator<?> emulator, SocketIO socket, int len, int flags, IntUnaryOperator call, IntUnaryOperator onEnd) {
        int ret = socket.checkReceive(flags);
        if (ret != 0) {
            return ret;
        }
        IntSupplier receive = () -> onEnd.applyAsInt(call.applyAsInt(0));
        if (!waitsToRead(socket, len)) {
            return receive.getAsInt();
        }
        if ((flags & SocketIO.MSG_WAITALL) == 0 || socket.hasMessages()) {
            return waitToRead(emulator, socket, flags, receive);
        }
        ReceiveWaiter waiter = new ReceiveWaiter(socket, len, flags, call, onEnd);
        if (waiter.canDispatch()) {
            return waiter.getResult();
        }
        if (!waiter.isStarted() && isNonBlock(emulator, socket, flags)) {
            return failWithoutWaiting(emulator);
        }
        if (canWait(emulator)) {
            return waitFor(emulator, waiter);
        }
        do {
            waiter.waitInJava();
        } while (!waiter.canDispatch());
        return waiter.getResult();
    }

    @Override
    protected int read(Emulator<?> emulator, int fd, Pointer buffer, int count) {
        return readWhenReady(emulator, fd, count, file -> read(emulator, file, buffer, count));
    }

    private int readWhenReady(Emulator<?> emulator, int fd, int count, ToIntFunction<DarwinFileIO> call) {
        DarwinFileIO file = fdMap.get(fd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        return waitsToRead(file, count) ? waitToRead(emulator, file, () -> call.applyAsInt(file)) : call.applyAsInt(file);
    }

    private static final int UIO_MAXIOV = 1024;

    /**
     * @return whether a call takes that many buffers
     */
    protected static boolean isBufferCount(int iovcnt) {
        return iovcnt > 0 && iovcnt <= UIO_MAXIOV;
    }

    protected final int readv(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        Pointer iov = context.getPointerArg(1);
        int iovcnt = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("readv fd={}, iov={}, iovcnt={}, LR={}", fd, iov, iovcnt, context.getLRPointer());
        }
        if (!isBufferCount(iovcnt)) {
            return -UnixEmulator.EINVAL;
        }
        int capacity = getCapacity(emulator, iov, iovcnt);
        return readWhenReady(emulator, fd, capacity, file -> scatter(emulator, iov, iovcnt, buffer -> read(emulator, file, buffer, capacity)));
    }

    @Override
    protected final int write(Emulator<?> emulator, FileIO file, byte[] data) {
        if (file instanceof LimitedFileIO) {
            return waitToWrite(emulator, (LimitedFileIO) file, data, written -> onWritten(emulator, file, data, written));
        }
        return change(emulator, file, DarwinInode.NOTE_WRITE, () -> super.write(emulator, file, data));
    }

    @Override
    protected final int ftruncate(Emulator<?> emulator, FileIO file, long length) {
        return change(emulator, file, DarwinInode.NOTE_ATTRIB, () -> super.ftruncate(emulator, file, length));
    }

    /**
     * Tells the kqueues that watch a regular file of the call that changes it.
     *
     * @param note for what the call does besides making the file longer
     */
    private static int change(Emulator<?> emulator, FileIO file, int note, IntSupplier call) {
        if (!(file instanceof RegularFileIO)) {
            return call.getAsInt();
        }
        RegularFileIO regularFile = (RegularFileIO) file;
        long length = regularFile.getLength();
        int ret = call.getAsInt();
        if (ret >= 0) {
            regularFile.getInode(emulator).post(regularFile.getLength() > length ? note | DarwinInode.NOTE_EXTEND : note);
        }
        return ret;
    }

    /**
     * Unlike on Linux the guest gets an error also when some of the data was written before it.
     */
    @Override
    protected final WriteWaiter createWriteWaiter(Emulator<?> emulator, LimitedFileIO file, byte[] data, int flags, WriteWaiter.Call call) {
        WriteWaiter waiter = super.createWriteWaiter(emulator, file, data, flags, call);
        waiter.setErrorFirst();
        return waiter;
    }

    /**
     * Makes of the kevent filters of a file what poll of XNU does.
     */
    @Override
    protected final int getPollResult(int fd, int events) {
        final int input = NewFileIO.POLLIN | DarwinFileIO.POLLRDNORM | DarwinFileIO.POLLPRI | DarwinFileIO.POLLRDBAND;
        final int output = NewFileIO.POLLOUT | DarwinFileIO.POLLWRBAND;
        if ((events & (input | output | NewFileIO.POLLHUP)) == 0) {
            return 0; // also for a file that is closed
        }
        DarwinFileIO file = fdMap.get(fd);
        if (file == null) {
            return NewFileIO.POLLNVAL;
        }
        int state = file.getPollEvents();
        int result = 0;
        if ((events & (input | NewFileIO.POLLHUP)) != 0 && (state & NewFileIO.POLLIN) != 0) {
            boolean ended = (state & DarwinFileIO.INPUT_ENDED) != 0;
            result |= ended ? NewFileIO.POLLHUP : 0;
            result |= events & (ended || !file.isSocket() ? input : NewFileIO.POLLIN | DarwinFileIO.POLLRDNORM);
        }
        if ((events & output) != 0 && (state & NewFileIO.POLLOUT) != 0) {
            result |= (state & DarwinFileIO.OUTPUT_ENDED) != 0 ? NewFileIO.POLLHUP : 0;
            result |= (result & NewFileIO.POLLHUP) == 0 ? events & output : 0;
        }
        return result;
    }

    protected final int poll(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer fds = context.getPointerArg(0);
        int nfds = context.getIntArg(1);
        int timeout = context.getIntArg(2); // negative for no limit
        if (log.isDebugEnabled()) {
            log.debug("poll fds={}, nfds={}, timeout={}", fds, nfds, timeout);
        }
        int count = pollFiles(fds, nfds);
        if (count > 0) {
            return count;
        }
        // Without a word of a file that another thread closes meanwhile
        IntBinaryOperator result = (fd, events) -> fdMap.containsKey(fd) ? getPollResult(fd, events) : 0;
        return waitForFiles(emulator, "poll", () -> pollFiles(fds, nfds, result) > 0, () -> pollFiles(fds, nfds, result), timeout);
    }

    private int waitForFiles(Emulator<?> emulator, String name, BooleanSupplier ready, IntSupplier call, long waitMillis) {
        if (canWait(emulator)) {
            return waitForFiles(emulator, ready, call, waitMillis);
        }
        waitInJava(name, ready, waitMillis);
        return call.getAsInt();
    }

    protected final int select(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int nfds = context.getIntArg(0);
        Pointer timeval = context.getPointerArg(4);
        if (nfds < 0) {
            return -UnixEmulator.EINVAL;
        }
        long waitMillis = -1;
        if (timeval != null) {
            long seconds = timeval.getLong(0);
            int micros = timeval.getInt(8);
            if (seconds < 0 || micros < 0 || micros >= 1000000) {
                return -UnixEmulator.EINVAL;
            }
            waitMillis = TimeUnit.SECONDS.toMillis(seconds) + (micros + 999) / 1000;
        }
        Selection selection = new Selection(nfds, context.getPointerArg(1), context.getPointerArg(2), context.getPointerArg(3));
        if (log.isDebugEnabled()) {
            log.debug("select nfds={}, {}, waitMillis={}", nfds, selection, waitMillis);
        }
        if (!selection.isOpen()) {
            return -UnixEmulator.EBADF;
        }
        return waitForFiles(emulator, "select", () -> !selection.isOpen() || selection.isReady(),
                () -> selection.isOpen() ? selection.finish() : -UnixEmulator.EBADF, waitMillis);
    }

    protected final int accept(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer addr = context.getPointerArg(1);
        Pointer addrlen = context.getPointerArg(2);
        if (log.isDebugEnabled()) {
            log.debug("accept sockfd={}, addr={}, addrlen={}", sockfd, addr, addrlen);
        }
        DarwinFileIO file = fdMap.get(sockfd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        if (!file.isSocket()) {
            return -UnixEmulator.ENOTSOCK;
        }
        SocketIO socket = (SocketIO) file;
        if (!socket.isListening()) {
            return socket.hasMessages() ? -UnixEmulator.EOPNOTSUPP : -UnixEmulator.EINVAL;
        }
        return waitToRead(emulator, socket, 0, socket::canAccept, 0, () -> { // SO_RCVTIMEO means nothing for it
            SocketIO connection = socket.accept(addr, addrlen);
            if (connection == null) {
                return socket.isListening() ? -UnixEmulator.EAGAIN : -UnixEmulator.ECONNABORTED; // another thread closed it
            }
            return addFileIO(connection);
        });
    }

    /**
     * @return 0, or a negative errno
     */
    private static int checkLocalSocket(int type, int protocol) {
        boolean known = (type == SocketIO.SOCK_STREAM || type == SocketIO.SOCK_DGRAM) && protocol == 0;
        return known ? 0 : -UnixEmulator.EPROTONOSUPPORT;
    }

    /**
     * socket for AF_UNIX
     */
    protected final int localSocket(Emulator<DarwinFileIO> emulator, int type, int protocol) {
        int ret = checkLocalSocket(type, protocol);
        return ret == 0 ? addFileIO(new LocalSocket(emulator, type == SocketIO.SOCK_DGRAM)) : ret;
    }

    protected final int socketpair(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int domain = context.getIntArg(0);
        int type = context.getIntArg(1);
        int protocol = context.getIntArg(2);
        Pointer sv = context.getPointerArg(3);
        if (log.isDebugEnabled()) {
            log.debug("socketpair domain={}, type={}, protocol={}, sv={}", domain, type, protocol, sv);
        }
        if (domain != SocketIO.AF_LOCAL) {
            return -UnixEmulator.EOPNOTSUPP;
        }
        int ret = checkLocalSocket(type, protocol);
        if (ret != 0) {
            return ret;
        }
        LocalSocket[] pair = LocalSocket.createPair(emulator, type == SocketIO.SOCK_DGRAM);
        for (int i = 0; i < pair.length; i++) {
            sv.setInt(i * 4L, addFileIO(pair[i]));
        }
        return 0;
    }

    /**
     * @return the descriptors of the end to read from and of the one to write to
     */
    protected final int[] pipe() {
        DarwinFileIO[] pipe = PipedFileIO.createPipe();
        int[] fds = {addFileIO(pipe[0]), addFileIO(pipe[1])};
        log.debug("pipe readfd={}, writefd={}", fds[0], fds[1]);
        return fds;
    }

    protected final int mkdir(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        String path = context.getPointerArg(0).getString(0);
        int mode = context.getIntArg(1);
        return toResult(emulator, "mkdir path=" + path + ", mode=0" + Integer.toOctalString(mode), emulator.getFileSystem().mkdir(path, applyMask(mode & 0777)));
    }

    protected final int rmdir(Emulator<?> emulator) {
        String path = emulator.getContext().getPointerArg(0).getString(0);
        return toResult(emulator, "rmdir path=" + path, emulator.getFileSystem().rmdir(path));
    }

    protected final int unlink(Emulator<?> emulator) {
        String path = FilenameUtils.normalize(emulator.getContext().getPointerArg(0).getString(0), true);
        return toResult(emulator, "unlink path=" + path, emulator.getFileSystem().unlink(path));
    }

    protected final int rename(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        String oldPath = context.getPointerArg(0).getString(0);
        String newPath = context.getPointerArg(1).getString(0);
        return toResult(emulator, "rename oldPath=" + oldPath + ", newPath=" + newPath, emulator.getFileSystem().rename(oldPath, newPath));
    }

    @Override
    protected final int checkOpen(Emulator<DarwinFileIO> emulator, DarwinFileIO file) {
        return file instanceof SimpleFileIO && file.getInode(emulator).isSocket() ? DarwinSyscall.EOPNOTSUPP : 0;
    }

    /**
     * @param mode the permission bits when the call makes the file
     */
    final int open(Emulator<DarwinFileIO> emulator, String pathname, int oflags, int mode) {
        int fd = open(emulator, pathname, oflags);
        if (fd == -1) {
            return fd;
        }
        if ((oflags & IOConstants.O_CLOEXEC) != 0) {
            fdMap.get(fd).fcntl(emulator, DarwinFileIO.F_SETFD, DarwinFileIO.FD_CLOEXEC);
        }
        if ((oflags & (IOConstants.O_CREAT | IOConstants.O_TRUNC)) == 0) {
            return fd;
        }
        DarwinInode inode = fdMap.get(fd).getInode(emulator);
        if (inode == null) {
            return fd;
        }
        if ((oflags & IOConstants.O_CREAT) != 0) {
            inode.create(applyMask(mode & 0777));
        }
        if ((oflags & IOConstants.O_TRUNC) != 0) {
            inode.post(DarwinInode.NOTE_ATTRIB);
        }
        return fd;
    }

    protected final int open_NOCANCEL(Emulator<DarwinFileIO> emulator, int offset) {
        RegisterContext context = emulator.getContext();
        Pointer pathname_p = context.getPointerArg(offset);
        int oflags = context.getIntArg(offset + 1);
        int mode = context.getIntArg(offset + 2);
        String pathname = pathname_p.getString(0);
        int fd = open(emulator, pathname, oflags, mode);
        if (log.isDebugEnabled()) {
            log.debug("open_NOCANCEL pathname={}, oflags=0x{}, mode={}, fd={}, LR={}", pathname, Integer.toHexString(oflags), Integer.toHexString(mode), fd, context.getLRPointer());
        }
        if (fd == -1) {
            setCarry(emulator);
            return emulator.getMemory().getLastErrno();
        } else {
            return fd;
        }
    }

    protected int getfsstat64(Emulator<DarwinFileIO> emulator, int off) {
        RegisterContext context = emulator.getContext();
        UnidbgPointer buf = context.getPointerArg(off);
        int bufSize = context.getIntArg(off + 1);
        int flags = context.getIntArg(off + 2);
        if (log.isDebugEnabled()) {
            log.debug("getfsstat64 buf={}, bufSize={}, flags=0x{}", buf, bufSize, Integer.toHexString(flags));
        }

        DarwinVolume[] volumes = DarwinVolume.values();
        if (buf == null) {
            return volumes.length;
        }

        buf.setSize(bufSize);
        int size = UnidbgStructure.calculateSize(StatFS.class);
        int count = Math.min(bufSize / size, volumes.length);
        for (int i = 0; i < count; i++) {
            volumes[i].stat(new StatFS(buf.share((long) i * size)));
        }
        if (verbose) {
            System.out.printf("getfsstat from %s%n", emulator.getContext().getLRPointer());
        }
        return count;
    }

    protected final int statfs64(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer path = context.getPointerArg(0);
        Pointer buf = context.getPointerArg(1);
        String pathname = path.getString(0);
        FileResult<DarwinFileIO> result = lookup(emulator, pathname);
        if (log.isDebugEnabled()) {
            log.debug("statfs64 pathname={}, buf={}, result={}", pathname, buf, result);
        }
        return result.isSuccess() ? result.io.fstatfs(new StatFS(buf)) : -result.errno;
    }

    protected final int fstatfs64(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        Pointer buf = context.getPointerArg(1);
        DarwinFileIO io = fdMap.get(fd);
        if (log.isDebugEnabled()) {
            log.debug("fstatfs64 fd={}, buf={}, io={}, LR={}", fd, buf, io, context.getLRPointer());
        }
        if (verbose) {
            System.out.printf("File fstatfs '%s' from %s%n", io, context.getLRPointer());
        }
        return io == null ? -UnixEmulator.EBADF : io.fstatfs(new StatFS(buf));
    }

    protected final int access(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer pathname = context.getPointerArg(0);
        int mode = context.getIntArg(1);
        String path = pathname.getString(0);
        if (log.isDebugEnabled()) {
            log.debug("access pathname={}, mode={}", path, mode);
        }
        return faccessat(emulator, path, mode);
    }

    /**
     * @param address or a negative errno
     */
    protected final void returnAddress(Emulator<?> emulator, long address) {
        if (address < 0) {
            returnResult(emulator, (int) address);
        } else {
            emulator.getBackend().reg_write(emulator.is32Bit() ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0, address);
        }
    }

    /**
     * The guest is root, who may read and write any file, but execute only one that somebody may.
     */
    protected final int faccessat(Emulator<DarwinFileIO> emulator, String pathname, int mode) {
        FileResult<DarwinFileIO> result = lookup(emulator, pathname);
        int errno = result.isSuccess() ? 0 : result.errno;
        if (errno == 0 && (mode & DarwinFileIO.X_OK) != 0 && !(result.io instanceof DirectoryFileIO)) {
            DarwinInode inode = result.io.getInode(emulator);
            if (inode != null && inode.isNotExecutable()) {
                errno = UnixEmulator.EACCES;
            }
        }
        if (verbose) {
            System.out.printf("File access%s '%s' with mode=0x%x from %s%n", errno == 0 ? "" : " failed", pathname, mode, emulator.getContext().getLRPointer());
        }
        if (errno == 0) {
            return 0;
        }
        emulator.getMemory().setErrno(errno);
        return -1;
    }

    /**
     * A call for what a file has besides its content. It takes a descriptor or a path before its other arguments.
     *
     * @param open  whether it is a descriptor
     * @param index of that argument
     * @param call  for the log
     * @return what the function returns, or a negative errno
     */
    private int callInode(Emulator<DarwinFileIO> emulator, boolean open, int index, String call, ToIntFunction<DarwinInode> function) {
        RegisterContext context = emulator.getContext();
        String name;
        FileResult<DarwinFileIO> result;
        if (open) {
            int fd = context.getIntArg(index);
            DarwinFileIO file = fdMap.get(fd);
            name = "fd=" + fd;
            result = file == null ? FileResult.failed(UnixEmulator.EBADF) : FileResult.success(file);
        } else {
            String path = context.getPointerArg(index).getString(0);
            name = "path=" + path;
            result = lookup(emulator, path);
        }
        DarwinInode inode = result.isSuccess() ? result.io.getInode(emulator) : null;
        int ret = !result.isSuccess() ? -result.errno : inode == null ? -UnixEmulator.EINVAL : function.applyAsInt(inode); // a pipe has none
        if (ret < 0) {
            log.info("{}, {}, ret={}", call, name, ret);
        } else {
            log.debug("{}, {}, ret={}", call, name, ret);
        }
        return ret;
    }

    protected final int chmod(Emulator<DarwinFileIO> emulator, boolean open) {
        int mode = emulator.getContext().getIntArg(1);
        return callInode(emulator, open, 0, "chmod mode=0" + Integer.toOctalString(mode), inode -> {
            inode.setMode(mode & 07777);
            return 0;
        });
    }

    private static final int KAUTH_ID_NONE = -101; // to keep the owner or the group

    protected final int chmodx_np(Emulator<DarwinFileIO> emulator, boolean open) {
        RegisterContext context = emulator.getContext();
        int uid = context.getIntArg(1);
        int gid = context.getIntArg(2);
        int mode = context.getIntArg(3);
        Pointer fsacl = context.getPointerArg(4);
        return callInode(emulator, open, 0, "chmodx_np uid=" + uid + ", gid=" + gid + ", mode=0" + Integer.toOctalString(mode) + ", fsacl=" + fsacl, inode -> {
            if (uid != KAUTH_ID_NONE || gid != KAUTH_ID_NONE) {
                inode.setOwner(uid == KAUTH_ID_NONE ? -1 : uid, gid == KAUTH_ID_NONE ? -1 : gid);
            }
            if (mode != -1) {
                inode.setMode(mode & 07777);
            }
            return 0;
        });
    }

    protected final int chown(Emulator<DarwinFileIO> emulator, boolean open) {
        RegisterContext context = emulator.getContext();
        int uid = context.getIntArg(1);
        int gid = context.getIntArg(2);
        return callInode(emulator, open, 0, "chown uid=" + uid + ", gid=" + gid, inode -> {
            inode.setOwner(uid, gid);
            return 0;
        });
    }

    protected final int chflags(Emulator<DarwinFileIO> emulator, boolean open) {
        int flags = emulator.getContext().getIntArg(1);
        return callInode(emulator, open, 0, "chflags flags=0x" + Integer.toHexString(flags), inode -> {
            inode.setFlags(flags);
            return 0;
        });
    }

    /**
     * @param index of the first argument
     */
    protected final int utimes(Emulator<DarwinFileIO> emulator, boolean open, int index) {
        Pointer times = emulator.getContext().getPointerArg(index + 1);
        FileTime now = FileTime.from(Instant.now());
        FileTime access = times == null ? now : getFileTime(emulator, times);
        FileTime modify = times == null ? now : getFileTime(emulator, times.share(emulator.getPointerSize() * 2L));
        return callInode(emulator, open, index, "utimes access=" + access + ", modify=" + modify, inode -> {
            inode.setTimes(access, modify);
            return 0;
        });
    }

    /**
     * @param time a struct timeval, whose microseconds are an int also in 64-bit code
     */
    private static FileTime getFileTime(Emulator<?> emulator, Pointer time) {
        long seconds = emulator.is64Bit() ? time.getLong(0) : time.getInt(0);
        int micros = time.getInt(emulator.getPointerSize());
        return FileTime.from(Instant.ofEpochSecond(seconds, TimeUnit.MICROSECONDS.toNanos(micros)));
    }

    protected final int getxattr(Emulator<DarwinFileIO> emulator, boolean open) {
        RegisterContext context = emulator.getContext();
        String name = context.getPointerArg(1).getString(0);
        Pointer value = context.getPointerArg(2);
        int size = context.getIntArg(3);
        int position = context.getIntArg(4);
        return callInode(emulator, open, 0, "getxattr name=" + name + ", value=" + value + ", size=" + size + ", position=" + position, inode -> {
            if (position != 0) {
                return -UnixEmulator.EINVAL;
            }
            byte[] data = inode.getXattr(name);
            return data == null ? noAttribute(emulator) : copyAttribute(data, value, size);
        });
    }

    private static int noAttribute(Emulator<?> emulator) {
        emulator.getMemory().setErrno(UnixEmulator.ENOATTR);
        return -1;
    }

    /**
     * @param buffer null to ask for the size
     */
    private static int copyAttribute(byte[] data, Pointer buffer, int size) {
        if (buffer != null) {
            if (size < data.length) {
                return -UnixEmulator.ERANGE;
            }
            buffer.write(0, data, 0, data.length);
        }
        return data.length;
    }

    protected final int setxattr(Emulator<DarwinFileIO> emulator, boolean open) {
        RegisterContext context = emulator.getContext();
        String name = context.getPointerArg(1).getString(0);
        Pointer value = context.getPointerArg(2);
        int size = context.getIntArg(3);
        int position = context.getIntArg(4);
        int options = context.getIntArg(5);
        return callInode(emulator, open, 0, "setxattr name=" + name + ", value=" + value + ", size=" + size + ", position=" + position + ", options=0x" + Integer.toHexString(options), inode -> {
            if (position != 0) {
                return -UnixEmulator.EINVAL;
            }
            boolean exists = inode.getXattr(name) != null;
            if ((options & DarwinFileIO.XATTR_CREATE) != 0 && exists) {
                return -UnixEmulator.EEXIST;
            }
            if ((options & DarwinFileIO.XATTR_REPLACE) != 0 && !exists) {
                return noAttribute(emulator);
            }
            inode.setXattr(name, value.getByteArray(0, size));
            return 0;
        });
    }

    protected final int removexattr(Emulator<DarwinFileIO> emulator, boolean open) {
        String name = emulator.getContext().getPointerArg(1).getString(0);
        return callInode(emulator, open, 0, "removexattr name=" + name, inode -> {
            if (inode.getXattr(name) == null) {
                return noAttribute(emulator);
            }
            inode.setXattr(name, null);
            return 0;
        });
    }

    protected final int listxattr(Emulator<DarwinFileIO> emulator, boolean open) {
        RegisterContext context = emulator.getContext();
        Pointer namebuf = context.getPointerArg(1);
        int size = context.getIntArg(2);
        return callInode(emulator, open, 0, "listxattr namebuf=" + namebuf + ", size=" + size, inode -> {
            StringBuilder names = new StringBuilder();
            for (String name : inode.getXattrNames()) {
                names.append(name).append('\0');
            }
            return copyAttribute(names.toString().getBytes(StandardCharsets.UTF_8), namebuf, size);
        });
    }

    /**
     * Gives the target without a zero at the end, as much of it as fits.
     */
    protected final int readlink(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        String path = context.getPointerArg(0).getString(0);
        Pointer buf = context.getPointerArg(1);
        int bufSize = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("readlink path={}, buf={}, bufSize={}", path, buf, bufSize);
        }
        String target = "/var/db/timezone/localtime".equals(path) ? "/var/db/timezone/zoneinfo/Asia/Shanghai" // the time zone
                : ((DarwinFileSystem) emulator.getFileSystem()).readLink(path);
        if (target == null) {
            FileResult<DarwinFileIO> result = lookup(emulator, path);
            return result.isSuccess() ? -UnixEmulator.EINVAL : -result.errno;
        }
        byte[] data = target.getBytes(StandardCharsets.UTF_8);
        int count = Math.min(data.length, bufSize);
        buf.write(0, data, 0, count);
        return count;
    }

    protected final boolean host_statistics(Pointer request, MachMsgHeader header) {
        HostStatisticsRequest args = new HostStatisticsRequest(request);
        args.unpack();
        if (log.isDebugEnabled()) {
            log.debug("host_statistics args={}", args);
        }

        if (args.flavor == HostStatisticsRequest.HOST_VM_INFO) {
            int size = UnidbgStructure.calculateSize(VMStatistics.class);
            HostStatisticsReply reply = new HostStatisticsReply(request, size);
            reply.unpack();

            header.toReply(false, reply.size());

            reply.writeVMStatistics();
            reply.retCode = 0;
            reply.host_info_outCnt = size / 4;
            reply.pack();

            if (log.isDebugEnabled()) {
                log.debug("host_statistics HOST_VM_INFO reply={}", reply);
            }
            return true;
        }

        return false;
    }

    /**
     * Makes a request the reply that has a result and nothing else.
     *
     * @param retCode a KERN_*, or another one of the server
     */
    static int replyResult(Pointer request, MachMsgHeader header, int retCode) {
        MigReply reply = new MigReply(request);
        header.toReply(false, reply.size());
        reply.NDR.int_rep = 1; // NDR_INT_LITTLE_ENDIAN
        reply.retCode = retCode;
        reply.pack();
        return MACH_MSG_SUCCESS;
    }

    private static final int BOOTSTRAP_UNKNOWN_SERVICE = 1102;

    private static final String LOGGER = "com.apple.system.logger"; // is answered by the ids of its messages in handleMessage

    private final Map<String, MachPort> services = new HashMap<>(); // of launchd
    private final Set<String> missingServices = new HashSet<>(); // that have been logged
    private DynamicStore dynamicStore;

    /**
     * What SCDynamicStore reads and watches. Values that are to be other ones can be set before the process starts, or later.
     */
    public final DynamicStore getDynamicStore() {
        if (dynamicStore == null) {
            try {
                dynamicStore = NetworkConfiguration.createStore(getNetworkInterfaces());
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
        return dynamicStore;
    }

    /**
     * @return a service of launchd, null when there is none of the name
     */
    private MachPort findService(Emulator<?> emulator, String name) {
        switch (name) {
            case LOGGER:
                return new MachPort(name);
            case NotificationCenter.SERVICE_NAME:
                return new MachPort(name, new NotificationCenter());
            case SecurityService.SERVICE_NAME:
                return new MachPort(name, new SecurityService(emulator.getFileSystem().getRootDir(), getEntitlements(emulator)));
            case DynamicStore.SERVICE_NAME:
                return new MachPort(name, getDynamicStore());
            default:
                return null;
        }
    }

    final int vproc_mig_look_up2(Emulator<?> emulator, Pointer request, MachMsgHeader header) {
        VprocMigLookupRequest args = new VprocMigLookupRequest(request);
        args.unpack();
        String serviceName = args.getServiceName();
        if (log.isDebugEnabled()) {
            log.debug("vproc_mig_look_up2 args={}, serviceName={}", args, serviceName);
        }

        if ("cy:com.saurik.substrated".equals(serviceName)) {
            return -1;
        }
        MachPort service = services.computeIfAbsent(serviceName, name -> findService(emulator, name));
        if (service == null) {
            if (missingServices.add(serviceName)) {
                log.info("No such service: {}", serviceName);
            }
            return replyResult(request, header, BOOTSTRAP_UNKNOWN_SERVICE);
        }

        VprocMigLookupReply reply = new VprocMigLookupReply(request);
        reply.unpack();

        header.toReply(true, reply.size());

        reply.body.msgh_descriptor_count = 1;
        reply.sp.setSendRight(ports.copyOut(service.makeSend()));
        reply.pack();

        log.debug("vproc_mig_look_up2 reply={}", reply);
        return MACH_MSG_SUCCESS;
    }

    final Map<String, MachPort> servicePorts = new HashMap<>();

    /**
     * @return the name of the port of an object of the kernel, for which there is one reference more
     */
    final int getServicePort(String serviceName) {
        return ports.copyOut(servicePorts.computeIfAbsent(serviceName, MachPort::new).makeSend());
    }

    protected String executableBundlePath;

    public void setExecutableBundlePath(String executableBundlePath) {
        this.executableBundlePath = executableBundlePath;
    }

    private int threadId;

    protected final int incrementThreadId(Emulator<?> emulator) {
        if (threadId == 0) {
            threadId = emulator.getPid();
        }
        return (++threadId) & 0xffff;
    }

    private Signals signals;

    private Signals getSignals(Emulator<?> emulator) {
        if (signals == null) {
            signals = new Signals(emulator);
        }
        return signals;
    }

    /**
     * Also tells the kqueues, whatever the process does with the signal. One for a thread they do not get.
     *
     * @return whether a handler is to run
     */
    private boolean sendToProcess(Emulator<?> emulator, int sig) {
        fdMap.values().stream().filter(KQueue.class::isInstance).distinct().forEach(file -> ((KQueue) file).onSignal(sig));
        return getSignals(emulator).sendToProcess(sig);
    }

    final PortSpace ports = new PortSpace();
    final MachPort taskPort = new MachPort("task");
    private final Map<Integer, ThreadPort> threadPorts = new HashMap<>(); // by the id of the thread

    private MachMessenger messenger;

    protected final MachMessenger getMessenger(Emulator<?> emulator) {
        if (messenger == null) {
            messenger = new MachMessenger(emulator, ports, taskPort, (message, request) -> handleMessage(emulator, message, request));
        }
        return messenger;
    }

    /**
     * Answers a message to the kernel or to a service.
     *
     * @param message the header with the request, which the reply takes the place of
     * @param request has the rights that came with it
     * @return MACH_MSG_SUCCESS, or what mach_msg returns in place of a reply
     */
    abstract int handleMessage(Emulator<?> emulator, UnidbgPointer message, MachMessage request);

    /**
     * @param tid 0 for the main thread
     * @return the name of its port, which is made for a new thread, and has one reference more
     */
    final int getThreadPort(int tid) {
        return ports.copyOut(threadPorts.computeIfAbsent(tid, ThreadPort::new).makeSend());
    }

    /**
     * @return the name of the port of the thread that runs
     */
    public final int thread_self_trap(Emulator<?> emulator) {
        Task task = emulator.get(Task.TASK_KEY);
        int port = getThreadPort(task == null || task.isMainThread() ? 0 : task.getId());
        log.debug("thread_self_trap port=0x{}", Integer.toHexString(port));
        return port;
    }

    private final Map<Integer, Integer> lockOwners = new HashMap<>(); // the port of a thread by its id

    /**
     * @return the port of the thread that runs, which stands for it in the locks that it has
     */
    final int getLockOwner(Emulator<?> emulator) {
        Task task = emulator.get(Task.TASK_KEY);
        return lockOwners.computeIfAbsent(task == null || task.isMainThread() ? 0 : task.getId(), this::getThreadPort);
    }

    /**
     * Has the thread wait until the one that has the lock gives it away, and takes it then.
     */
    final void waitForLock(Emulator<?> emulator, Pointer lock, int owner) {
        if (canWait(emulator)) {
            waitFor(emulator, new LockWaiter(lock, owner));
        }
        log.warn("os_unfair_lock {} is taken from the thread with port 0x{} by that with port 0x{}: no other thread runs meanwhile, LR={}",
                lock, Integer.toHexString(lock.getInt(0)), Integer.toHexString(owner), emulator.getContext().getLRPointer());
        lock.setInt(0, owner);
    }

    protected final int pthread_kill(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int threadPort = context.getIntArg(0);
        int sig = context.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("pthread_kill threadPort={}, sig={}", threadPort, sig);
        }
        Signals signals = getSignals(emulator);
        MachPort port = ports.getPort(threadPort);
        Task thread = port instanceof ThreadPort ? signals.getThread(((ThreadPort) port).getThreadId()) : null;
        if (thread == null) {
            return -UnixEmulator.ESRCH;
        }
        if (!Signals.isValid(sig)) {
            return -UnixEmulator.EINVAL;
        }
        return handleSignal(sig != 0 && signals.send(thread, sig));
    }

    /**
     * What the library asks after a call that a signal ended, to end the thread when another one has cancelled it.
     */
    protected final int pthread_canceled(Emulator<?> emulator) {
        int action = emulator.getContext().getIntArg(0);
        if (action != 0) {
            throw new UnsupportedOperationException("pthread_canceled action=" + action);
        }
        return -UnixEmulator.EINVAL; // it was not: pthread_markcancel is not there
    }

    protected final int _semaphore_wait_trap(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int port = context.getIntArg(0);
        if (log.isDebugEnabled()) {
            log.debug("_semaphore_wait_trap port={}, LR={}", port, context.getLRPointer());
            createBreaker(emulator).debug("_semaphore_wait_trap port=" + port);
        }
        int result = checkSemaphore(port);
        if (result != Mach.KERN_SUCCESS) {
            return result;
        }
        SemaphorePort semaphore = getSemaphore(port);
        if (canWait(emulator)) {
            return waitForSemaphore(emulator, semaphore, -1);
        }
        if (LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
            createBreaker(emulator).debug("_semaphore_wait_trap port=" + port);
        }
        return semaphore.take(Mach.KERN_SUCCESS, Mach.KERN_TERMINATED); // goes on even if it was not signaled: nobody would do it meanwhile
    }

    protected final int semaphore_timedwait_trap(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int port = context.getIntArg(0);
        long sec = context.getIntArg(1) & 0xffffffffL;
        int nsec = context.getIntArg(2);
        if (log.isDebugEnabled()) {
            log.debug("semaphore_timedwait_trap port={}, sec={}, nsec={}, LR={}", port, sec, nsec, context.getLRPointer());
        }
        int result = checkSemaphore(port);
        return result == Mach.KERN_SUCCESS ? waitForSemaphore(emulator, getSemaphore(port), toMillis(sec, nsec)) : result;
    }

    /**
     * @return its name
     */
    protected final int createSemaphore(int value) {
        return ports.copyOut(new SemaphorePort(value).makeSend());
    }

    /**
     * vm_allocate without VM_FLAGS_ANYWHERE, which realloc tries first, to have more memory behind a large block.
     *
     * @param address where the address is, which becomes that of the first page
     */
    protected final int allocateAt(Emulator<?> emulator, Pointer address, long start, long size, int flags) {
        long begin = start - start % emulator.getPageSize();
        long length = ARM.alignSize(size, emulator.getPageSize()); // even if that ends before the range does
        boolean allocated = ((MachOLoader) emulator.getMemory()).allocateAt(begin, length, (flags & MachO.VM_FLAGS_OVERWRITE) != 0);
        if (log.isDebugEnabled()) {
            log.debug("allocateAt start=0x{}, size=0x{}, flags=0x{}, allocated={}", Long.toHexString(start), Long.toHexString(size), Integer.toHexString(flags), allocated);
        }
        if (!allocated) {
            return Mach.KERN_NO_SPACE;
        }
        address.setPointer(0, UnidbgPointer.pointer(emulator, begin));
        return Mach.KERN_SUCCESS;
    }

    /**
     * @return a KERN_*, KERN_SUCCESS only for the name of a semaphore
     */
    private int checkSemaphore(int name) {
        int result = ports.checkSend(name);
        return result == Mach.KERN_SUCCESS && !(ports.getPort(name) instanceof SemaphorePort) ? Mach.KERN_INVALID_ARGUMENT : result;
    }

    private SemaphorePort getSemaphore(int name) {
        return (SemaphorePort) ports.getPort(name);
    }

    protected final int signalSemaphore(int name) {
        int result = checkSemaphore(name);
        if (result == Mach.KERN_SUCCESS) {
            getSemaphore(name).signal();
        }
        return result;
    }

    private static long toMillis(long sec, int nsec) {
        return TimeUnit.SECONDS.toMillis(sec) + TimeUnit.NANOSECONDS.toMillis(nsec);
    }

    /**
     * @param waitMillis negative to wait without a limit
     */
    private int waitForSemaphore(Emulator<?> emulator, SemaphorePort semaphore, long waitMillis) {
        return waitForSemaphore(emulator, semaphore, waitMillis, () -> semaphore.take(Mach.KERN_OPERATION_TIMED_OUT, Mach.KERN_TERMINATED), Mach.KERN_ABORTED);
    }

    private int waitForSemaphore(Emulator<?> emulator, SemaphorePort semaphore, long waitMillis, IntSupplier call, int interruptedResult) {
        if (canWait(emulator)) {
            return waitFor(emulator, new PollWaiter(semaphore::isReady, call, waitMillis, () -> interruptedResult));
        }
        waitInJava("semaphore", semaphore::isReady, waitMillis);
        return call.getAsInt();
    }

    protected final int semwait_signal(Emulator<?> emulator, int cond_sem, int mutex_sem, int timeout, int relative, long tv_sec, int tv_nsec) {
        if (log.isDebugEnabled()) {
            log.debug("semwait_signal cond_sem={}, mutex_sem={}, timeout={}, relative={}, tv_sec={}, tv_nsec={}", cond_sem, mutex_sem, timeout, relative, tv_sec, tv_nsec);
        }
        if (mutex_sem != 0 || timeout != relative) {
            throw new UnsupportedOperationException("semwait_signal cond_sem=" + cond_sem + ", mutex_sem=" + mutex_sem + ", timeout=" + timeout + ", relative=" + relative + ", tv_sec=" + tv_sec + ", tv_nsec=" + tv_nsec);
        }
        long waitMillis = timeout == 0 && canWait(emulator) ? -1 : toMillis(tv_sec, tv_nsec);
        if (checkSemaphore(cond_sem) != Mach.KERN_SUCCESS) {
            return -UnixEmulator.EINVAL;
        }
        SemaphorePort semaphore = getSemaphore(cond_sem);
        return waitForSemaphore(emulator, semaphore, waitMillis, () -> semaphore.take(-UnixEmulator.ETIMEDOUT, -UnixEmulator.EINVAL), -UnixEmulator.EINTR);
    }

    protected int disable_threadsignal(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        int status = context.getIntArg(0);
        if (log.isDebugEnabled()) {
            log.debug("disable_threadsignal status={}", status);
        }
        Task task = emulator.get(Task.TASK_KEY);
        if (task == emulator.getThreadDispatcher().getRunningTask() &&
                !task.getSignalTaskList().isEmpty()) {
            throw new ThreadContextSwitchException().setReturnValue(0);
        }
        return 0;
    }

    protected final int sigpending(Emulator<?> emulator) {
        Pointer set = emulator.getContext().getPointerArg(0);
        Signals signals = getSignals(emulator);
        long pending = signals.getPendingMask(getCurrentThread(emulator));
        if (log.isDebugEnabled()) {
            log.debug("sigpending set={}, pending=0x{}", set, Long.toHexString(pending));
        }
        set.setInt(0, (int) pending);
        return 0;
    }

    private Task getCurrentThread(Emulator<?> emulator) {
        Task task = emulator.get(Task.TASK_KEY);
        return getSignals(emulator).getThread(task.getId());
    }

    protected final int sigwait(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer set = context.getPointerArg(0);
        Pointer sig = context.getPointerArg(1);
        long mask = getMask(set);
        if (log.isDebugEnabled()) {
            log.debug("sigwait set={}, sig={}, LR={}", new UnixSigSet(mask), sig, context.getLRPointer());
        }
        if (mask == 0) {
            return -UnixEmulator.EINVAL;
        }
        Signals signals = getSignals(emulator);
        for (Task thread : signals.getThreads()) { // also one that waits for another thread
            int signum = signals.take(thread, mask);
            if (signum != 0) {
                sig.setInt(0, signum);
                return 0;
            }
        }
        if (canWait(emulator) && emulator.getThreadDispatcher().getTaskCount() > 1) { // else none can come
            Task thread = getCurrentThread(emulator);
            int[] taken = new int[1];
            BooleanSupplier ready = () -> taken[0] != 0 || (taken[0] = signals.take(thread, mask)) != 0;
            return waitWithMask(emulator, new SignalWaiter(signals, thread, new UnixSigSet(mask), ready, () -> {
                sig.setInt(0, taken[0]);
                return 0;
            }), ~mask);
        }
        log.info("sigwait set={}, sig={}, LR={}", new UnixSigSet(mask), sig, context.getLRPointer());
        if (LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
            emulator.attach().debug("sigwait");
        }
        return 0;
    }

    /**
     * Waits for a signal with another mask.
     */
    protected final int sigsuspend(Emulator<?> emulator) {
        long mask = emulator.getContext().getIntArg(0) & 0xffffffffL;
        if (log.isDebugEnabled()) {
            log.debug("sigsuspend mask={}, LR={}", new UnixSigSet(mask), emulator.getContext().getLRPointer());
        }
        return waitWithMask(emulator, new MaskedPollWaiter(getSignals(emulator), getCurrentThread(emulator), () -> false, () -> -UnixEmulator.EINTR, -1), mask);
    }

    protected final int kill(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int pid = context.getIntArg(0);
        int sig = context.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("kill pid={}, sig={}", pid, sig);
        }
        if (!Signals.isValid(sig)) {
            return -UnixEmulator.EINVAL;
        }
        if (pid != 0 && pid != emulator.getPid()) {
            throw new UnsupportedOperationException("kill pid=" + pid + ", sig=" + sig + ", LR=" + context.getLRPointer());
        }
        return handleSignal(sig != 0 && sendToProcess(emulator, sig));
    }

    @Override
    protected int sigaction(Emulator<?> emulator, int signum, Pointer act, Pointer oldact) {
        SigAction action = act == null ? null : new SigAction(emulator, act);
        SigAction lastAction = getSignals(emulator).getAction(signum);
        if (log.isDebugEnabled()) {
            log.debug("sigaction signum={}, action={}, lastAction={}", signum, action, lastAction);
        }
        if (action != null) { // else it only asks
            getSignals(emulator).setAction(signum, action);
        }
        if (oldact != null) {
            if (lastAction == null) {
                oldact.write(0, new byte[emulator.getPointerSize() + 8], 0, emulator.getPointerSize() + 8); // SIG_DFL
            } else {
                lastAction.write(emulator, oldact);
            }
        }
        return 0;
    }

    // https://github.com/lunixbochs/usercorn/blob/master/go/kernel/mach/thread.go
    protected int thread_selfid(Emulator<?> emulator) {
        Task task = emulator.get(Task.TASK_KEY);
        if (task != null) {
            if (task.isMainThread()) {
                return emulator.getPid();
            } else if (task instanceof ThreadTask) {
                ThreadTask thread = (ThreadTask) task;
                return thread.getId();
            }
        }
        log.debug("thread_selfid");
        return 1;
    }

    private static final int SIG_BLOCK = 1; /* block specified signal set */
    private static final int SIG_UNBLOCK = 2; /* unblock specified signal set */
    private static final int SIG_SETMASK = 3; /* set specified signal set */

    protected final int pthread_sigmask(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return changeMask(emulator, context.getIntArg(0), context.getPointerArg(1), context.getPointerArg(2), Collections.singleton(getCurrentThread(emulator)));
    }

    /**
     * Changes the mask of every thread.
     */
    @Override
    protected final int sigprocmask(Emulator<?> emulator, int how, Pointer set, Pointer oldset) {
        return changeMask(emulator, how, set, oldset, getSignals(emulator).getThreads());
    }

    private int changeMask(Emulator<?> emulator, int how, Pointer set, Pointer oldset, Collection<Task> threads) {
        Signals signals = getSignals(emulator);
        long old = signals.getMask(getCurrentThread(emulator));
        if (log.isDebugEnabled()) {
            log.debug("changeMask how={}, set={}, oldset={}, old=0x{}, threads={}, LR={}", how, set, oldset, Long.toHexString(old), threads, emulator.getContext().getLRPointer());
        }
        if (set != null && (how < SIG_BLOCK || how > SIG_SETMASK)) {
            return -UnixEmulator.EINVAL;
        }
        boolean handled = false;
        if (set != null) {
            long mask = getMask(set);
            for (Task thread : threads) {
                handled |= signals.setMask(thread, changeMask(signals.getMask(thread), how, mask));
            }
        }
        if (oldset != null) {
            oldset.setInt(0, (int) old);
        }
        return handleSignal(handled);
    }

    private static long changeMask(long former, int how, long mask) {
        return how == SIG_BLOCK ? former | mask : how == SIG_UNBLOCK ? former & ~mask : mask;
    }

    private static long getMask(Pointer set) {
        return set.getInt(0) & 0xffffffffL;
    }

    /**
     * The network interfaces that native code sees with getifaddrs, ioctl and lookups of routes. Override this to give others.
     */
    public List<DarwinInterface> getNetworkInterfaces() throws IOException {
        return DarwinInterface.getDefaults();
    }

    /**
     * A connect that can also bind the socket. The interface to use means nothing here.
     */
    protected final int connectx(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer src = context.getPointerArg(1);
        int srclen = context.getIntArg(2);
        Pointer dst = context.getPointerArg(3);
        int dstlen = context.getIntArg(4);
        int scope = context.getIntArg(5);
        int association = context.getIntArg(6);
        Pointer connection = context.getPointerArg(7);
        if (log.isDebugEnabled()) {
            log.debug("connectx sockfd={}, src={}, srclen={}, dst={}, dstlen={}, scope={}, association={}, connection={}, LR={}", sockfd, src, srclen, dst, dstlen, scope, association, connection, context.getLRPointer());
        }
        DarwinFileIO file = fdMap.get(sockfd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        if (dst == null) {
            return -UnixEmulator.EINVAL;
        }
        if (dstlen > (dst.getByte(0) & 0xff)) {
            throw new UnsupportedOperationException(Inspector.inspectString(dst.getByteArray(0, dstlen), "connectx to more than one address"));
        }
        if (connection != null) {
            connection.setInt(0, 1); // the only one of the socket, also when the call has yet to wait for it
        }
        int result = src == null ? 0 : file.bind(src, srclen);
        if (result == 0) {
            result = connect(emulator, file, dst, dstlen);
        }
        if (connection != null && result != 0 && result != -UnixEmulator.EINPROGRESS) {
            connection.setInt(0, 0);
        }
        return result;
    }

    protected final int kqueue(Emulator<?> emulator) {
        KQueue queue = new KQueue(fdMap, getMessenger(emulator));
        log.debug("kqueue {}", queue);
        return addFileIO(queue);
    }

    private final DescriptorGuards guards = new DescriptorGuards(fdMap);

    protected final int guarded_open_np(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        String pathname = context.getPointerArg(0).getString(0);
        Pointer guard = context.getPointerArg(1);
        int guardFlags = context.getIntArg(2);
        int oflags = context.getIntArg(3);
        int mode = context.getIntArg(4);
        if (log.isDebugEnabled()) {
            log.debug("guarded_open_np pathname={}, guard={}, guardFlags=0x{}, oflags=0x{}, mode={}, LR={}", pathname, guard, Integer.toHexString(guardFlags), Integer.toHexString(oflags), Integer.toOctalString(mode), context.getLRPointer());
        }
        if (DescriptorGuards.isInvalid(guard, guardFlags) || (oflags & IOConstants.O_CLOEXEC) == 0) {
            return -UnixEmulator.EINVAL;
        }
        int fd = open(emulator, pathname, oflags, mode);
        if (fd != -1) {
            guards.add(fd, guard, guardFlags);
        }
        return fd;
    }

    protected final int guarded_close_np(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        Pointer guard = context.getPointerArg(1);
        int error = guards.check(fd, guard);
        log.debug("guarded_close_np fd={}, guard={}, error={}", fd, guard, error);
        return error == 0 ? close(emulator, fd) : resultOf(emulator, error);
    }

    protected final int change_fdguard_np(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int fd = context.getIntArg(0);
        int result = guards.change(emulator, fd, context.getPointerArg(1), context.getIntArg(2), context.getPointerArg(3), context.getIntArg(4), context.getPointerArg(5));
        log.debug("change_fdguard_np fd={}, result={}", fd, result);
        return resultOf(emulator, result);
    }

    /**
     * @param result one for {@link #returnResult}, but it may also be EPERM, whose negative is -1 and tells nothing there
     */
    private static int resultOf(Emulator<?> emulator, int result) {
        if (result == -UnixEmulator.EPERM) {
            emulator.getMemory().setErrno(UnixEmulator.EPERM);
        }
        return result;
    }

    protected final int guarded_kqueue_np(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        Pointer guard = context.getPointerArg(0);
        int guardFlags = context.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("guarded_kqueue_np guard={}, guardFlags=0x{}, LR={}", guard, Integer.toHexString(guardFlags), context.getLRPointer());
        }
        if (DescriptorGuards.isInvalid(guard, guardFlags)) {
            return -UnixEmulator.EINVAL;
        }
        int fd = kqueue(emulator);
        guards.add(fd, guard, guardFlags);
        return fd;
    }

    /**
     * @param extended true for kevent64, false for kevent
     * @param timeout null to wait without a limit
     */
    protected final int kevent(Emulator<?> emulator, int kq, Pointer changelist, int nchanges, Pointer eventlist, int nevents, boolean extended, TimeSpec timeout) {
        if (log.isDebugEnabled()) {
            log.debug("kevent kq={}, changelist={}, nchanges={}, eventlist={}, nevents={}, extended={}, timeout={}, LR={}", kq, changelist, nchanges, eventlist, nevents, extended, timeout, emulator.getContext().getLRPointer());
        }
        if (timeout != null && !timeout.isValid()) {
            return -UnixEmulator.EINVAL;
        }
        DarwinFileIO file = fdMap.get(kq);
        if (!(file instanceof KQueue)) {
            return -UnixEmulator.EBADF;
        }
        KQueue queue = (KQueue) file;
        if (queue.isForOther(extended)) {
            return -UnixEmulator.EINVAL;
        }
        int ret = queue.change(emulator, changelist, nchanges, eventlist, nevents);
        if (ret != 0 || nevents == 0) {
            return resultOf(emulator, ret);
        }
        long waitMillis = -1;
        if (timeout != null) {
            long nanos = timeout.toNanos();
            waitMillis = TimeUnit.NANOSECONDS.toMillis(nanos) + (nanos % 1000000 == 0 ? 0 : 1);
        }
        return waitForFiles(emulator, "kevent", () -> queue.isClosed() || queue.canRead(),
                () -> queue.isClosed() ? -UnixEmulator.EBADF : queue.getEvents(eventlist, nevents), waitMillis);
    }

    private UnidbgPointer thread_start;
    protected int pthreadSize;

    protected int bsdthread_register(UnidbgPointer thread_start, int pthreadSize) {
        this.thread_start = thread_start;
        this.pthreadSize = pthreadSize;
        return 0;
    }

    protected int bsdthread_terminate(Emulator<DarwinFileIO> emulator) {
        RegisterContext context = emulator.getContext();
        final UnidbgPointer freeaddr = context.getPointerArg(0);
        final int freesize = context.getIntArg(1);
        int kport = context.getIntArg(2);
        int joinsem = context.getIntArg(3);
        if (log.isDebugEnabled()) {
            log.debug("bsdthread_terminate freeaddr={}, freesize={}, kport={}, joinsem={}", freeaddr, freesize, kport, joinsem);
        }
        ports.deallocate(kport);
        if (joinsem != 0) {
            signalSemaphore(joinsem);
        }
        Task task = emulator.get(Task.TASK_KEY);
        if (task instanceof ThreadTask) {
            ThreadTask threadTask = (ThreadTask) task;
            threadPorts.remove(threadTask.getId()).destroy();
            threadTask.setExitStatus(0);
            emulator.getMemory().munmap(freeaddr.peer, freesize);
            throw new ThreadContextSwitchException().setReturnValue(0);
        }
        return 0;
    }

    protected long bsdthread_create(Emulator<?> emulator, UnidbgPointer start_routine, UnidbgPointer arg, UnidbgPointer stack, UnidbgPointer thread, int flags) {
        int threadId = incrementThreadId(emulator);

        if (thread == null) {
            if (thread_start == null || pthreadSize <= 0) {
                throw new IllegalStateException();
            }

            int stackSize = (int) stack.toUIntPeer();
            int pageSize = emulator.getPageSize();
            MemoryBlock memoryBlock = emulator.getMemory().malloc(pageSize + stackSize + pthreadSize, true);
            thread = memoryBlock.getPointer().share(pageSize + stackSize, 0);

            String msg = "bsdthread_create start_routine=" + start_routine + ", arg=" + arg + ", stack=" + stack + ", thread=" + thread + ", flags=0x" + Integer.toHexString(flags);
            if (threadDispatcherEnabled) {
                if (log.isDebugEnabled()) {
                    log.debug(msg);
                }

                if (verbose) {
                    System.out.printf("bsdthread_create start_routine=%s, stack=%s, thread=%s%n", start_routine, stack, thread);
                }
                if (log.isTraceEnabled()) {
                    createBreaker(emulator).debug("bsdthread_create start_routine=" + start_routine);
                }

                // The new thread stores its port itself once it is set up: pthread_join waits for that
                emulator.getThreadDispatcher().addThread(new BsdThread(emulator, threadId, getThreadPort(threadId), thread_start, thread, start_routine, arg, stackSize));
            } else {
                Pthread pThread = Pthread.create(emulator, thread);
                pThread.setMachThreadSelf(getThreadPort(threadId));
                pThread.pack();
                log.info(msg);
            }
            return thread.peer;
        } else {
            throw new UnsupportedOperationException();
        }
    }

    protected int swtch_pri(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int pri = context.getIntArg(0);
        if (log.isDebugEnabled()) {
            log.debug("swtch_pri pri={}, LR={}", pri, context.getLRPointer());
        }
        yieldThread(emulator, 0);
        if (log.isDebugEnabled() || LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
            createBreaker(emulator).debug("swtch_pri pri=" + pri);
        }
        return 0;
    }

    /**
     * Lets the other threads run before the call returns.
     */
    final void yieldThread(Emulator<?> emulator, int result) {
        if (canWait(emulator)) {
            throw new ThreadContextSwitchException().setReturnValue(result);
        }
    }

    private static final int SWITCH_OPTION_NONE = 0;
    private static final int SWITCH_OPTION_DEPRESS = 1;
    private static final int SWITCH_OPTION_WAIT = 2;
    private static final int SWITCH_OPTION_DISPATCH_CONTENTION = 3;
    private static final int SWITCH_OPTION_OSLOCK_DEPRESS = 4;
    private static final int SWITCH_OPTION_OSLOCK_WAIT = 5;

    /**
     * What a thread calls that cannot have a lock, like that of OSSpinLockLock, for the one that has it to run.
     */
    protected final int thread_switch(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int thread_name = context.getIntArg(0);
        int option = context.getIntArg(1);
        long option_time = context.getIntArg(2) & 0xffffffffL;
        if (log.isDebugEnabled()) {
            log.debug("thread_switch thread_name={}, option={}, option_time={}, LR={}", thread_name, option, option_time, context.getLRPointer());
        }
        switch (option) {
            case SWITCH_OPTION_NONE:
            case SWITCH_OPTION_DEPRESS:
            case SWITCH_OPTION_OSLOCK_DEPRESS:
                yieldThread(emulator, 0);
                return 0;
            case SWITCH_OPTION_WAIT:
            case SWITCH_OPTION_OSLOCK_WAIT:
                return sleepThread(emulator, option_time);
            case SWITCH_OPTION_DISPATCH_CONTENTION: // the time is in microseconds
                return sleepThread(emulator, (option_time + 999) / 1000);
            default:
                return Mach.KERN_INVALID_ARGUMENT;
        }
    }

    /**
     * @return 0, also when a signal ends it
     */
    private int sleepThread(Emulator<?> emulator, long millis) {
        if (canWait(emulator)) {
            return waitFor(emulator, new PollWaiter(() -> false, () -> 0, millis, () -> 0));
        }
        waitInJava("thread_switch", () -> false, millis);
        return 0;
    }

    protected String getKernelOsType() {
        return "Darwin";
    }

    protected String getKernelOsRelease() {
        return "14.0.0";
    }

    protected String getKernelVersion() {
        return String.format("%s Kernel Version %s: Thu May 15 23:17:54 PDT 2014; root:xnu-2423.10.71~1/RELEASE_ARM64_S5L8960X", getKernelOsType(), getKernelOsRelease());
    }

    protected String getBuildVersion() {
        return "11D257"; // of iOS 7.1.2, as in SystemVersion.plist
    }

    protected String getKernelHostName() {
        return "unidbg.local";
    }

}
