package com.github.unidbg.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;

public abstract class AbstractFileIO implements NewFileIO {

    private static final Logger log = LoggerFactory.getLogger(AbstractFileIO.class);

    public static final int F_GETFL = 3; /* get file status flags */
    public static final int F_SETFL = 4; /* set file status flags */
    private static final int F_ADDFILESIGS = 61; /* add signature from same file (used by dyld for shared libs) */

    protected int oflags;

    protected AbstractFileIO(int oflags) {
        this.oflags = oflags;
    }

    protected abstract void setFlags(long arg);

    @Override
    public int fcntl(Emulator<?> emulator, int cmd, long arg) {
        switch (cmd) {
            case F_GETFL:
                return oflags;
            case F_SETFL:
                setFlags(arg);
                return 0;
            case F_ADDFILESIGS:
                return 0;
        }
        log.warn("fcntl fails with EINVAL for a command that is not implemented: cmd={}, arg=0x{}, file={} of {}, LR={}", cmd, Long.toHexString(arg), this, getClass().getName(), emulator.getContext().getLRPointer());
        return -UnixEmulator.EINVAL;
    }

    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        if (log.isTraceEnabled()) {
            emulator.attach().debug("Unsupported ioctl request=0x" + Long.toHexString(request) + " on " + getClass().getName());
        }
        log.warn("ioctl fails with ENOTTY for a request that is not implemented: request=0x{}, argp=0x{}, file={} of {}, LR={}", Long.toHexString(request), Long.toHexString(argp), this, getClass().getName(), emulator.getContext().getLRPointer());
        return -UnixEmulator.ENOTTY;
    }

    @Override
    public int bind(Pointer addr, int addrlen) {
        return -UnixEmulator.ENOTSOCK;
    }

    @Override
    public int listen(int backlog) {
        return -UnixEmulator.ENOTSOCK;
    }

    @Override
    public int connect(Pointer addr, int addrlen) {
        return -UnixEmulator.ENOTSOCK;
    }

    @Override
    public int setsockopt(int level, int optname, Pointer optval, int optlen) {
        return -UnixEmulator.ENOTSOCK;
    }

    @Override
    public int getsockopt(int level, int optname, Pointer optval, Pointer optlen) {
        return -UnixEmulator.ENOTSOCK;
    }

    @Override
    public int getsockname(Pointer addr, Pointer addrlen) {
        return -UnixEmulator.ENOTSOCK;
    }

    @Override
    public int sendto(byte[] data, int flags, Pointer dest_addr, int addrlen) {
        return -UnixEmulator.ENOTSOCK;
    }

    @Override
    public int recvfrom(Backend backend, Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        return -UnixEmulator.ENOTSOCK;
    }

    /**
     * That of what has no position, like a socket. A file has its own, which leaves a whence here that it does not know.
     */
    @Override
    public long lseek(long offset, int whence) {
        return whence >= SEEK_SET && whence <= SEEK_END ? -UnixEmulator.ESPIPE : -UnixEmulator.EINVAL;
    }

    @Override
    public int ftruncate(long length) {
        return -UnixEmulator.EINVAL; // it has no length
    }

    @Override
    public int getpeername(Pointer addr, Pointer addrlen) {
        return -UnixEmulator.ENOTSOCK;
    }

    @Override
    public int shutdown(int how) {
        return -UnixEmulator.ENOTSOCK;
    }

    @Override
    public final long mmap2(Emulator<?> emulator, long addr, int aligned, int prot, long offset, int length) throws IOException {
        Backend backend = emulator.getBackend();
        int partSize = getMmapPartSize();
        byte[] data = getMmapData(addr, offset, Math.min(length, partSize));
        if (data == null) {
            int error = getMmapError();
            log.warn("mmap fails with errno {} for what has no content to map: offset={}, length={}, file={} of {}, LR={}", -error, offset, length, this, getClass().getName(), emulator.getContext().getLRPointer());
            return error;
        }
        backend.mem_map(addr, aligned, prot);
        emulator.getMemory().pointer(addr).write(data);
        for (int copied = data.length; data.length == partSize && copied < length; copied += data.length) {
            data = getMmapData(addr + copied, offset + copied, Math.min(length - copied, partSize));
            emulator.getMemory().pointer(addr + copied).write(data);
        }
        return addr;
    }

    /**
     * @return the content from the offset on, shorter than the length where the file ends, or null for what is no file that can be mapped
     */
    protected byte[] getMmapData(long addr, long offset, int length) throws IOException {
        return null;
    }

    /**
     * @return how much of the content is asked for at a time: all of it, unless the parts of a large one cost no more
     */
    protected int getMmapPartSize() {
        return Integer.MAX_VALUE;
    }

    /**
     * @return the negative errno of mapping what cannot be mapped
     */
    protected int getMmapError() {
        return -UnixEmulator.ENODEV;
    }

    @Override
    public void close() {
        throw new AbstractMethodError(getClass().getName());
    }

    private static final int O_ACCMODE = 3;
    private static final int O_RDONLY = 0;
    private static final int O_WRONLY = 1;

    /**
     * That of what nothing can be written to, like a directory or a file of epoll.
     */
    @Override
    public int write(byte[] data) {
        return (oflags & O_ACCMODE) == O_RDONLY ? -UnixEmulator.EBADF : -UnixEmulator.EINVAL;
    }

    /**
     * That of what nothing can be read from.
     */
    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        return (oflags & O_ACCMODE) == O_WRONLY ? -UnixEmulator.EBADF : -UnixEmulator.EINVAL;
    }

    @Override
    public int pread(Backend backend, Pointer buffer, int count, long offset) {
        long position = lseek(0, SEEK_CUR);
        if (position < 0) {
            return (int) position; // a pipe or a socket
        }
        lseek(offset, SEEK_SET);
        int read = read(backend, buffer, count);
        lseek(position, SEEK_SET);
        return read;
    }

    @Override
    public FileIO dup2() {
        return this;
    }

    @Override
    public String getPath() {
        throw new AbstractMethodError(getClass().getName());
    }

    @Override
    public boolean canRead() {
        return true;
    }

    protected boolean stdio;

    @Override
    public boolean isStdIO() {
        return stdio;
    }

}
