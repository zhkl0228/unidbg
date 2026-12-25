package com.github.unidbg.file.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.BaseFileIO;
import com.github.unidbg.linux.struct.StatFS;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;

public abstract class BaseAndroidFileIO extends BaseFileIO implements AndroidFileIO {

    public BaseAndroidFileIO(int oflags) {
        super(oflags);
    }

    protected static final int TCGETS = 0x5401; // what isatty asks

    private static final int F_GETLK = 5;
    private static final short F_UNLCK = 2;

    @Override
    public int fcntl(Emulator<?> emulator, int cmd, long arg) {
        if (cmd == F_GETLK) {
            UnidbgPointer.pointer(emulator, arg).setShort(0, F_UNLCK); // l_type: no other process holds a lock
            return 0;
        }
        if (cmd == F_GETFL) {
            return oflags & ~(IOConstants.O_CREAT | IOConstants.O_EXCL | IOConstants.O_TRUNC | IOConstants.O_CLOEXEC); // those are for open only
        }
        return super.fcntl(emulator, cmd, arg);
    }

    private static final int FIONREAD = 0x541b;
    private static final int FIONBIO = 0x5421;

    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        if (request == FIONBIO) {
            boolean nonBlock = UnidbgPointer.pointer(emulator, argp).getInt(0) != 0;
            setFlags(nonBlock ? oflags | IOConstants.O_NONBLOCK : oflags & ~IOConstants.O_NONBLOCK);
            return 0;
        }
        if (request == FIONREAD) {
            int available = available();
            if (available < 0) {
                return available;
            }
            UnidbgPointer.pointer(emulator, argp).setInt(0, available);
            return 0;
        }
        return super.ioctl(emulator, request, argp);
    }

    /**
     * @return how many bytes there are to read, for FIONREAD, or a negative errno
     */
    protected int available() {
        throw new UnsupportedOperationException("FIONREAD of " + getClass().getName());
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        throw new UnsupportedOperationException(getClass().getName());
    }

    @Override
    public int getdents64(Pointer dirp, int size) {
        throw new UnsupportedOperationException(getClass().getName());
    }

    @Override
    public int ftruncate(long length) {
        return -UnixEmulator.EINVAL;
    }

    @Override
    public AndroidFileIO accept(Pointer addr, Pointer addrlen) {
        throw new UnsupportedOperationException(getClass().getName());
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
    public int getpeername(Pointer addr, Pointer addrlen) {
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

    @Override
    public int shutdown(int how) {
        return -UnixEmulator.ENOTSOCK;
    }

    /**
     * The file system the file is on: the one of /data, override it to tell another size.
     */
    @Override
    public int statfs(StatFS statFS) {
        statFS.setType(0xef53);
        statFS.setBlockSize(0x1000);
        statFS.f_blocks = 0x3235af;
        statFS.f_bfree = 0x2b5763;
        statFS.f_bavail = 0x2b5763;
        statFS.f_files = 0xcccb0;
        statFS.f_ffree = 0xcbd2e;
        statFS.f_fsid = new int[] { 0xd3609fe8, 0x4970d6b };
        statFS.setNameLen(0xff);
        statFS.setFrSize(0x1000);
        statFS.setFlags(0x426);
        statFS.pack();
        return 0;
    }

    @Override
    protected void setFlags(long arg) {
        final int flags = IOConstants.O_APPEND | IOConstants.O_NONBLOCK; // how the file was opened stays
        oflags = oflags & ~flags | (int) arg & flags;
    }
}
