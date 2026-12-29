package com.github.unidbg.unix;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.MemoryAccessException;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.file.AbstractFileIO;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.thread.GuestProcess;
import com.github.unidbg.thread.GuestProcesses;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadContextSwitchException;
import com.github.unidbg.thread.Waiter;
import com.github.unidbg.unix.file.LimitedFileIO;
import com.github.unidbg.unix.file.StreamSocket;
import com.github.unidbg.unix.syscall.ProcessIds;
import com.github.unidbg.unix.thread.MaskedPollWaiter;
import com.github.unidbg.unix.thread.PollWaiter;
import com.github.unidbg.unix.thread.ReadWaiter;
import com.github.unidbg.unix.thread.WriteWaiter;
import com.sun.jna.Memory;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.BitSet;
import java.util.List;
import java.util.Optional;
import java.util.function.BooleanSupplier;
import java.util.function.IntBinaryOperator;
import java.util.function.IntConsumer;
import java.util.function.IntSupplier;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.function.ToIntFunction;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;

/**
 * The system calls that wait for a file, and those for sockets. While one waits the other threads of the guest run, or it
 * waits in Java without them. Errors are the negative numbers of {@link UnixEmulator}.
 */
public abstract class BlockingSyscallHandler<T extends NewFileIO> extends UnixSyscallHandler<T> {

    private static final Logger log = LoggerFactory.getLogger(BlockingSyscallHandler.class);

    /**
     * @return O_NONBLOCK of the platform
     */
    protected abstract int getNonBlockFlag();

    /**
     * @return MSG_DONTWAIT of the platform
     */
    protected abstract int getDontWaitFlag();

    /**
     * @param flags those of a send, 0 for a write
     * @return whether they leave the thread the SIGPIPE that it gets when the other end is closed
     */
    protected abstract boolean raisesPipeSignal(int flags);

    /**
     * Sends a SIGPIPE to a thread.
     *
     * @return whether a handler is to run
     */
    protected abstract boolean raisePipeSignal(Emulator<?> emulator, Task thread);

    /**
     * Has the thread wait, and makes its call go on once that is over.
     */
    public static int waitFor(Emulator<?> emulator, Waiter waiter) {
        emulator.getThreadDispatcher().getRunningTask().setWaiter(emulator, waiter);
        throw new ThreadContextSwitchException();
    }

    /**
     * What kill does.
     *
     * @param pid          as {@link ProcessIds#select} takes it
     * @param includesSelf whether the current process is one of all
     * @param send         sends the signal to the process that is current then, and tells whether a handler is to run. Null to only ask
     *                     whether there is a process
     */
    protected static int sendToProcesses(Emulator<?> emulator, ProcessIds processIds, int pid, boolean includesSelf, BooleanSupplier send) {
        GuestProcesses processes = emulator.getThreadDispatcher().getProcesses();
        GuestProcess current = processes.getCurrent();
        List<GuestProcess> receivers = processes.getAll().stream().filter(processIds.select(emulator, pid)).collect(Collectors.toList());
        if (pid == -1 && !includesSelf) {
            receivers.remove(current);
        }
        if (receivers.isEmpty()) {
            return processIds.isStarter(pid) ? -UnixEmulator.EPERM : -UnixEmulator.ESRCH;
        }
        if (send == null) {
            return 0;
        }
        for (GuestProcess receiver : receivers) {
            if (receiver != current) {
                receiver.post(send::getAsBoolean);
            }
        }
        return handleSignal(receivers.contains(current) && send.getAsBoolean());
    }

    /**
     * @param selected which children the process waits for
     * @param ended    whether it waits for one that has ended, the others are never told of: no child stops
     * @param onEnded  gets the child, and gives what the call returns
     */
    public static int waitForChild(Emulator<?> emulator, Predicate<GuestProcess> selected, boolean ended, boolean waits, ToIntFunction<GuestProcess> onEnded) {
        GuestProcess process = emulator.getThreadDispatcher().getProcesses().getCurrent();
        Supplier<Stream<GuestProcess>> children = () -> process.getChildren().stream().filter(selected).filter(child -> ended || !child.isEnded());
        BooleanSupplier ready = () -> children.get().allMatch(child -> false) || children.get().anyMatch(GuestProcess::isEnded);
        IntSupplier call = () -> {
            Optional<GuestProcess> child = children.get().filter(GuestProcess::isEnded).findFirst();
            return child.map(onEnded::applyAsInt).orElse(-UnixEmulator.ECHILD);
        };
        return waitFor(emulator, ready, call, waits);
    }

    /**
     * Makes a call once it is ready.
     *
     * @param waits whether the thread waits for that, the call returns 0 otherwise
     */
    public static int waitFor(Emulator<?> emulator, BooleanSupplier ready, IntSupplier call, boolean waits) {
        if (ready.getAsBoolean()) {
            return call.getAsInt();
        }
        return waits ? waitFor(emulator, new ReadWaiter(ready, call, 0, 0)) : 0;
    }

    /**
     * Waits as the waiter says, while the thread has another mask of signals.
     */
    protected static int waitWithMask(Emulator<?> emulator, MaskedPollWaiter waiter, long mask) {
        emulator.getThreadDispatcher().getRunningTask().setWaiter(emulator, waiter);
        waiter.setMask(mask);
        throw new ThreadContextSwitchException();
    }

    /**
     * @param handled whether a handler is to run, which it does before the call returns
     */
    public static int handleSignal(boolean handled) {
        if (handled) {
            throw new ThreadContextSwitchException().setReturnValue(0);
        }
        return 0;
    }

    /**
     * Makes a poll or a select, once a file is ready or the time is up.
     */
    protected final int waitForFiles(Emulator<?> emulator, BooleanSupplier ready, IntSupplier call, long waitMillis) {
        if (ready.getAsBoolean()) {
            return call.getAsInt();
        }
        return waitFor(emulator, new PollWaiter(askInThread(emulator, ready), call, waitMillis));
    }

    /**
     * Asks as the thread that calls this, whichever runs then: a file with signals has those of the thread.
     */
    protected static BooleanSupplier askInThread(Emulator<?> emulator, BooleanSupplier ready) {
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
     * @param flags those of a send or a receive, 0 for another call
     * @return whether the call fails where it would have to wait
     */
    protected final boolean isNonBlock(Emulator<?> emulator, FileIO file, int flags) {
        return (flags & getDontWaitFlag()) != 0 || (file.fcntl(emulator, AbstractFileIO.F_GETFL, 0) & getNonBlockFlag()) != 0;
    }

    /**
     * EAGAIN, after the other threads have run: the guest may try again and again until one of them has done its part.
     */
    protected final int failWithoutWaiting(Emulator<?> emulator) {
        returnResult(emulator, -UnixEmulator.EAGAIN);
        throw new ThreadContextSwitchException();
    }

    /**
     * Makes a call that reads from a file, once there is something to read.
     */
    protected final int waitToRead(Emulator<?> emulator, NewFileIO file, IntSupplier call) {
        return waitToRead(emulator, file, 0, call);
    }

    /**
     * @param flags those of a receive, which can ask not to wait
     */
    protected final int waitToRead(Emulator<?> emulator, NewFileIO file, int flags, IntSupplier call) {
        return waitToRead(emulator, file, flags, file::canRead, file.getReceiveTimeout(), call);
    }

    /**
     * @param canRead       whether the call has something to give at once: data, a connection or an error
     * @param timeoutMillis 0 to wait without a limit
     */
    protected final int waitToRead(Emulator<?> emulator, NewFileIO file, int flags, BooleanSupplier canRead, long timeoutMillis, IntSupplier call) {
        if (canRead.getAsBoolean()) {
            return call.getAsInt();
        }
        if (isNonBlock(emulator, file, flags)) {
            return failWithoutWaiting(emulator);
        }
        return waitFor(emulator, new ReadWaiter(askInThread(emulator, canRead), call, timeoutMillis, UnixEmulator.EAGAIN));
    }

    /**
     * @param flags those of a send, 0 for a write
     */
    protected WriteWaiter createWriteWaiter(Emulator<?> emulator, LimitedFileIO file, byte[] data, int flags, WriteWaiter.Call call) {
        WriteWaiter waiter = new WriteWaiter(file, data, call);
        if (isNonBlock(emulator, file, flags)) {
            waiter.setDontWait();
        }
        if (raisesPipeSignal(flags)) {
            Task thread = emulator.get(Task.TASK_KEY);
            waiter.setRaiseSignal(() -> raisePipeSignal(emulator, thread));
        }
        return waiter;
    }

    protected final WriteWaiter createSendWaiter(Emulator<?> emulator, LimitedFileIO file, byte[] data, int flags, Pointer dest_addr, int addrlen) {
        return createWriteWaiter(emulator, file, data, flags,
                rest -> file.sendto(rest, flags | getDontWaitFlag(), dest_addr, addrlen));
    }

    /**
     * @param onEnd gets what the write returns
     */
    protected final int waitToWrite(Emulator<?> emulator, LimitedFileIO file, byte[] data, IntConsumer onEnd) {
        WriteWaiter waiter = createWriteWaiter(emulator, file, data, 0, rest -> file.write(rest, true));
        waiter.setOnEnd(onEnd);
        return waitToWrite(emulator, waiter);
    }

    protected final int waitToWrite(Emulator<?> emulator, WriteWaiter waiter) {
        if (!waiter.canDispatch()) {
            return waitFor(emulator, waiter);
        }
        int written = waiter.getResult();
        return written == -UnixEmulator.EAGAIN ? failWithoutWaiting(emulator) : written;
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
        if (ret == -UnixEmulator.EAGAIN && !isNonBlock(emulator, file, 0)) {
            return waitForPlace(emulator, (LimitedFileIO) file, () -> super.connect(emulator, file, addr, addrlen));
        }
        if ((ret != -UnixEmulator.EINPROGRESS && ret != -UnixEmulator.EALREADY) || isNonBlock(emulator, file, 0)) {
            return ret;
        }
        StreamSocket socket = (StreamSocket) file;
        return waitFor(emulator, new ReadWaiter(() -> !socket.isConnecting(), socket::getConnectResult, socket.getSendTimeout(), -ret));
    }

    /**
     * Connects to a socket of the guest that has as many connections waiting as it takes, once it accepts one.
     */
    private int waitForPlace(Emulator<?> emulator, LimitedFileIO file, IntSupplier connect) {
        int[] result = {-UnixEmulator.EAGAIN};
        BooleanSupplier ready = () -> {
            if (result[0] == -UnixEmulator.EAGAIN) {
                result[0] = connect.getAsInt();
            }
            return result[0] != -UnixEmulator.EAGAIN;
        };
        return waitFor(emulator, new ReadWaiter(ready, () -> result[0], file.getSendTimeout(), UnixEmulator.EAGAIN));
    }

    /**
     * Has an open wait for somebody who opens the other end of a pipe with a name, or who unlocks the file. A signal can end
     * that, which closes the file again.
     *
     * @param onOpen gives what the call returns
     */
    protected final int waitToOpen(Emulator<?> emulator, int fd, BooleanSupplier isOpen, IntSupplier onOpen) {
        if (isOpen.getAsBoolean()) {
            return onOpen.getAsInt();
        }
        return waitFor(emulator, new ReadWaiter(isOpen, onOpen, 0, 0) {
            @Override
            protected int getResult() {
                int result = super.getResult();
                if (result < 0) {
                    removeFile(fd);
                }
                return result;
            }
        });
    }

    private static final int F_DUPFD = 0;

    /**
     * @return the command of fcntl that is like F_DUPFD, and sets close-on-exec for the new descriptor
     */
    protected abstract int getDupCloexecCommand();

    @Override
    protected int fcntl(Emulator<?> emulator, int fd, int cmd, long arg) {
        if (cmd != F_DUPFD && cmd != getDupCloexecCommand()) {
            return super.fcntl(emulator, fd, cmd, arg);
        }
        if ((int) arg < 0) {
            return fdMap.containsKey(fd) ? -UnixEmulator.EINVAL : -UnixEmulator.EBADF;
        }
        int copy = dup2(fd, getFreeFd((int) arg));
        if (copy >= 0) {
            setCloseOnExec(copy, cmd != F_DUPFD);
        }
        return copy;
    }

    protected final int dup(Emulator<?> emulator) {
        return dup2(emulator.getContext().getIntArg(0), getMinFd());
    }

    protected final int dup2(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        return dup2(context.getIntArg(0), context.getIntArg(1));
    }

    @SuppressWarnings("unchecked")
    protected final int dup2(int fd, int newFd) {
        T file = fdMap.get(fd);
        if (log.isDebugEnabled()) {
            log.debug("dup2 fd={}, newFd={}, file={}", fd, newFd, file);
        }
        if (file == null || newFd < 0) {
            return -UnixEmulator.EBADF;
        }
        if (fd != newFd) {
            T copy = (T) file.dup2();
            removeFile(newFd);
            fdMap.put(newFd, copy);
        }
        return newFd;
    }

    protected final int recvfrom(Emulator<?> emulator, int sockfd, Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        if (log.isDebugEnabled()) {
            log.debug("recvfrom sockfd={}, buf={}, len={}, flags={}, src_addr={}, addrlen={}", sockfd, buf, len, flags, src_addr, addrlen);
        }
        T file = fdMap.get(sockfd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        if (!file.isSocket()) {
            return -UnixEmulator.ENOTSOCK;
        }
        return receive(emulator, file, buf, len, flags, src_addr, addrlen);
    }

    /**
     * Receives from a socket, once there is something.
     */
    protected int receive(Emulator<?> emulator, T socket, Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        IntSupplier call = () -> socket.recvfrom(emulator.getBackend(), buf, len, flags & ~getDontWaitFlag(), src_addr, addrlen);
        return waitsToRead(socket, len) ? waitToRead(emulator, socket, flags, call) : call.getAsInt();
    }

    /**
     * @return how many bytes the buffers of an iovec hold
     */
    public static int getCapacity(Emulator<?> emulator, Pointer iov, int iovcnt) {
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
    public static byte[] gather(Emulator<?> emulator, Pointer iov, int iovcnt) {
        long pointerSize = emulator.getPointerSize();
        ByteBuffer buffer = ByteBuffer.allocate(getCapacity(emulator, iov, iovcnt));
        for (int i = 0; i < iovcnt; i++) {
            int iov_len = iov.getInt((i * 2L + 1) * pointerSize);
            if (iov_len > 0) {
                buffer.put(getBase(iov, i * 2L * pointerSize).getByteArray(0, iov_len));
            }
        }
        return buffer.array();
    }

    private static Pointer getBase(Pointer iov, long offset) {
        Pointer base = iov.getPointer(offset);
        if (base == null) {
            throw new MemoryAccessException("iov_base", 0, 0, null);
        }
        return base;
    }

    /**
     * Makes one read, and fills the buffers of an iovec with it, one after the other.
     */
    public static int scatter(Emulator<?> emulator, Pointer iov, int iovcnt, ToIntFunction<Pointer> read) {
        Memory buffer = new Memory(Math.max(getCapacity(emulator, iov, iovcnt), 1));
        int count = read.applyAsInt(buffer);
        scatter(emulator, iov, iovcnt, buffer, count);
        return count;
    }

    /**
     * Fills the buffers of an iovec with what was read, one after the other.
     *
     * @param count can be more than they hold
     */
    public static void scatter(Emulator<?> emulator, Pointer iov, int iovcnt, Pointer buffer, int count) {
        long pointerSize = emulator.getPointerSize();
        int capacity = getCapacity(emulator, iov, iovcnt);
        int offset = 0;
        for (int i = 0; i < iovcnt && offset < Math.min(count, capacity); i++) {
            int length = Math.min(iov.getInt((i * 2L + 1) * pointerSize), Math.min(count, capacity) - offset);
            if (length > 0) {
                getBase(iov, i * 2L * pointerSize).write(0, buffer.getByteArray(offset, length), 0, length);
                offset += length;
            }
        }
    }

    /**
     * @return whether a read of that many bytes waits until there is something
     */
    protected boolean waitsToRead(T file, int count) {
        return true;
    }

    protected int bind(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer addr = context.getPointerArg(1);
        int addrlen = context.getIntArg(2);
        return bind(emulator, sockfd, addr, addrlen);
    }

    protected int listen(Emulator<T> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        int backlog = context.getIntArg(1);
        return listen(emulator, sockfd, backlog);
    }

    protected int getpeername(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        Pointer addr = context.getPointerArg(1);
        Pointer addrlen = context.getPointerArg(2);
        if (log.isDebugEnabled()) {
            log.debug("getpeername sockfd={}, addr={}, addrlen={}", sockfd, addr, addrlen);
        }
        FileIO file = fdMap.get(sockfd);
        return file == null ? -UnixEmulator.EBADF : file.getpeername(addr, addrlen);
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
        return file == null ? -UnixEmulator.EBADF : file.getsockname(addr, addrlen);
    }

    protected final int shutdown(Emulator<?> emulator) {
        RegisterContext context = emulator.getContext();
        int sockfd = context.getIntArg(0);
        int how = context.getIntArg(1);
        if (log.isDebugEnabled()) {
            log.debug("shutdown sockfd={}, how={}", sockfd, how);
        }
        FileIO file = fdMap.get(sockfd);
        return file == null ? -UnixEmulator.EBADF : file.shutdown(how);
    }

    protected final int setsockopt(int sockfd, int level, int optname, Pointer optval, int optlen) {
        if (log.isDebugEnabled()) {
            log.debug("setsockopt sockfd={}, level={}, optname={}, optval={}, optlen={}", sockfd, level, optname, optval, optlen);
        }
        FileIO file = fdMap.get(sockfd);
        return file == null ? -UnixEmulator.EBADF : file.setsockopt(level, optname, optval, optlen);
    }

    protected final int getsockopt(int sockfd, int level, int optname, Pointer optval, Pointer optlen) {
        if (log.isDebugEnabled()) {
            log.debug("getsockopt sockfd={}, level={}, optname={}, optval={}, optlen={}", sockfd, level, optname, optval, optlen);
        }
        FileIO file = fdMap.get(sockfd);
        return file == null ? -UnixEmulator.EBADF : file.getsockopt(level, optname, optval, optlen);
    }

    private static final int READABLE = NewFileIO.POLLIN | NewFileIO.POLLHUP | NewFileIO.POLLERR;
    private static final int WRITABLE = NewFileIO.POLLOUT | NewFileIO.POLLERR;

    /**
     * The files of a select. Nothing is ever ready for the third set.
     */
    protected final class Selection {

        private final int size;
        private final Pointer readfds, writefds, exceptfds;
        private final BitSet read, write, except;

        public Selection(int nfds, Pointer readfds, Pointer writefds, Pointer exceptfds) {
            this.size = (nfds + 7) / 8;
            this.readfds = readfds;
            this.writefds = writefds;
            this.exceptfds = exceptfds;
            this.read = getFds(readfds, nfds);
            this.write = getFds(writefds, nfds);
            this.except = getFds(exceptfds, nfds);
        }

        private BitSet getFds(Pointer fds, int nfds) {
            return fds == null ? new BitSet() : BitSet.valueOf(fds.getByteArray(0, size)).get(0, nfds);
        }

        private BitSet getReady(BitSet fds, int events) {
            BitSet ready = new BitSet();
            fds.stream().filter(fd -> fdMap.containsKey(fd) && (fdMap.get(fd).getPollEvents() & events) != 0).forEach(ready::set);
            return ready;
        }

        private int setReady(Pointer fds, BitSet ready) {
            if (fds != null) {
                fds.write(0, Arrays.copyOf(ready.toByteArray(), size), 0, size);
            }
            return ready.cardinality();
        }

        public IntStream files() {
            return IntStream.concat(IntStream.concat(read.stream(), write.stream()), except.stream());
        }

        public boolean isOpen() {
            return files().allMatch(fdMap::containsKey);
        }

        public boolean isReady() {
            return !getReady(read, READABLE).isEmpty() || !getReady(write, WRITABLE).isEmpty();
        }

        /**
         * Leaves the files that are ready in the sets.
         *
         * @return how many there are
         */
        public int finish() {
            return setReady(readfds, getReady(read, READABLE)) + setReady(writefds, getReady(write, WRITABLE)) + setReady(exceptfds, new BitSet());
        }

        @Override
        public String toString() {
            return "read=" + read + ", write=" + write + ", except=" + except;
        }
    }

    /**
     * @param events what a poll asks for
     * @return what it tells about a file
     */
    protected int getPollResult(int fd, int events) {
        T file = fdMap.get(fd);
        return file == null ? NewFileIO.POLLNVAL : file.getPollEvents() & (events | NewFileIO.POLLERR | NewFileIO.POLLHUP);
    }

    /**
     * The files of a poll.
     */
    protected static final class Poll {

        private final Pointer fds;
        private final int[] descriptors;
        private final short[] events; // that the guest asks for
        private final IntBinaryOperator result;

        /**
         * @param result gives what is ready of a file, by its descriptor and what the poll asks for
         */
        public Poll(Pointer fds, int nfds, IntBinaryOperator result) {
            this.fds = fds;
            this.descriptors = new int[nfds];
            this.events = new short[nfds];
            for (int i = 0; i < nfds; i++) {
                descriptors[i] = fds.getInt(i * 8L);
                events[i] = fds.getShort(i * 8L + 4);
            }
            this.result = result;
        }

        private short getReady(int index) {
            int fd = descriptors[index];
            return fd < 0 ? 0 : (short) result.applyAsInt(fd, events[index]);
        }

        public boolean isReady() {
            return IntStream.range(0, descriptors.length).anyMatch(i -> getReady(i) != 0);
        }

        /**
         * Tells the guest what is ready.
         *
         * @return how many of the files are
         */
        public int finish() {
            int count = 0;
            for (int i = 0; i < descriptors.length; i++) {
                short ready = getReady(i);
                log.debug("poll fd={}, events={}, revents={}", descriptors[i], events[i], ready);
                fds.setShort(i * 8L + 6, ready);
                count += ready == 0 ? 0 : 1;
            }
            return count;
        }
    }

}
