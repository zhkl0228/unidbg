package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.file.AbstractFileIO;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.linux.file.DirectoryFileIO;
import com.github.unidbg.linux.file.MemoryFileIO;
import com.github.unidbg.linux.struct.Stat64;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.struct.TimeSpec64;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.Syscall;
import com.sun.jna.Memory;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Map;
import java.util.function.IntSupplier;
import java.util.function.ToIntFunction;

/**
 * Calls for files that take the same arguments on arm and on arm64.
 */
final class FileCalls {

    private static final Logger log = LoggerFactory.getLogger(FileCalls.class);

    private static final int AT_SYMLINK_NOFOLLOW = 0x100;
    private static final int AT_EACCESS = 0x200;
    private static final int AT_NO_AUTOMOUNT = 0x800;
    private static final int AT_EMPTY_PATH = 0x1000;
    private static final int AT_STATX_SYNC_TYPE = 0x6000;

    /**
     * As much as Linux reads or writes with one call.
     */
    private static final long MAX_COUNT = 0x7ffff000;

    private final AndroidSyscallHandler handler;
    private final Map<Integer, AndroidFileIO> files;

    FileCalls(AndroidSyscallHandler handler, Map<Integer, AndroidFileIO> files) {
        this.handler = handler;
        this.files = files;
    }

    void addTo(Map<String, Syscall> calls) {
        calls.put("sendfile", (emulator, arguments) -> sendFile(emulator, arguments, emulator.is64Bit()));
        calls.put("sendfile64", (emulator, arguments) -> sendFile(emulator, arguments, true));
        calls.put("copy_file_range", this::copyFileRange);
        calls.put("preadv", (emulator, arguments) -> readVector(emulator, arguments, arguments.getWide(3, 3)));
        calls.put("pwritev", (emulator, arguments) -> writeVector(emulator, arguments, arguments.getWide(3, 3)));
        calls.put("preadv2", (emulator, arguments) -> withFlags(arguments, () -> isAtPosition(arguments) ? handler.readv(emulator) : readVector(emulator, arguments, arguments.getWide(3, 3))));
        calls.put("pwritev2", (emulator, arguments) -> withFlags(arguments, () -> isAtPosition(arguments) ? handler.writev(emulator) : writeVector(emulator, arguments, arguments.getWide(3, 3))));
        calls.put("fadvise64", (emulator, arguments) -> checkRange(emulator, arguments.getInt(0), arguments.getInt(3)));
        calls.put("arm_fadvise64_64", (emulator, arguments) -> checkRange(emulator, arguments.getInt(0), arguments.getInt(1)));
        calls.put("readahead", (emulator, arguments) -> readAhead(emulator, arguments.getInt(0)));
        calls.put("sync_file_range", (emulator, arguments) -> checkRange(emulator, arguments.getInt(0), 0));
        calls.put("arm_sync_file_range", (emulator, arguments) -> checkRange(emulator, arguments.getInt(0), 0));
        calls.put("syncfs", (emulator, arguments) -> files.containsKey(arguments.getInt(0)) ? 0 : -UnixEmulator.EBADF);
        calls.put("statx", (emulator, arguments) -> getStatus((AndroidEmulator) emulator, arguments));
        calls.put("faccessat2", (emulator, arguments) -> checkAccess((AndroidEmulator) emulator, arguments));
        calls.put("close_range", this::closeRange);
        calls.put("memfd_create", (emulator, arguments) -> createMemoryFile((AndroidEmulator) emulator, arguments));
        calls.put("mknod", (emulator, arguments) -> makeNode((AndroidEmulator) emulator, IO.AT_FDCWD, arguments.getPointer(0), arguments.getInt(1)));
        calls.put("mknodat", (emulator, arguments) -> makeNode((AndroidEmulator) emulator, arguments.getInt(0), arguments.getPointer(1), arguments.getInt(2)));
    }

    /**
     * @return whether it has a content with a length, as a device, a pipe or a directory does not
     */
    private static boolean isRegular(Emulator<?> emulator, AndroidFileIO file) {
        return file.getInode(emulator) != null && !(file instanceof DirectoryFileIO);
    }

    private static long getLength(FileIO file) {
        long position = file.lseek(0, FileIO.SEEK_CUR);
        long length = file.lseek(0, FileIO.SEEK_END);
        file.lseek(position, FileIO.SEEK_SET);
        return length;
    }

    static int getAccessMode(Emulator<?> emulator, FileIO file) {
        return file.fcntl(emulator, AbstractFileIO.F_GETFL, 0) & IOConstants.O_ACCMODE;
    }

    private static boolean isAppending(Emulator<?> emulator, FileIO file) {
        return (file.fcntl(emulator, AbstractFileIO.F_GETFL, 0) & IOConstants.O_APPEND) != 0;
    }

    /**
     * What a call reads from one file for another, at a position that it moves.
     */
    private final class Source {
        private final Emulator<?> emulator;
        private final int fd;
        private final AndroidFileIO file;
        private final Pointer offset; // null for the position of the file
        private final boolean wide; // whether the offset has 64 bits
        private final long start;

        Source(Emulator<?> emulator, int fd, Pointer offset, boolean wide) {
            this.emulator = emulator;
            this.fd = fd;
            this.file = files.get(fd);
            this.offset = offset;
            this.wide = wide;
            this.start = offset == null ? file.lseek(0, FileIO.SEEK_CUR) : wide ? offset.getLong(0) : offset.getInt(0);
        }

        /**
         * @return no more than the file has
         */
        private byte[] read(long count) {
            int length = (int) Math.min(Math.min(count, MAX_COUNT), Math.max(getLength(file) - start, 0));
            if (length == 0) {
                return new byte[0];
            }
            Memory memory = new Memory(length);
            return memory.getByteArray(0, handler.pread(emulator, fd, memory, length, start));
        }

        private void move(int written) {
            if (written <= 0) {
                return;
            }
            long end = start + written;
            if (offset == null) {
                file.lseek(end, FileIO.SEEK_SET);
            } else if (wide) {
                offset.setLong(0, end);
            } else {
                offset.setInt(0, (int) end);
            }
        }
    }

    /**
     * Reads as far as the file goes, and writes what there is room for.
     */
    private int sendFile(Emulator<?> emulator, Arguments arguments, boolean wide) {
        AndroidFileIO out = files.get(arguments.getInt(0));
        AndroidFileIO in = files.get(arguments.getInt(1));
        if (out == null || in == null || getAccessMode(emulator, out) == IOConstants.O_RDONLY || getAccessMode(emulator, in) == IOConstants.O_WRONLY) {
            return -UnixEmulator.EBADF;
        }
        if (!isRegular(emulator, in) || isAppending(emulator, out)) {
            return -UnixEmulator.EINVAL;
        }
        Source source = new Source(emulator, arguments.getInt(1), arguments.getOptionalPointer(2), wide);
        if (source.start < 0) {
            return -UnixEmulator.EINVAL;
        }
        byte[] data = source.read(arguments.getLong(3));
        return data.length == 0 ? 0 : handler.write(emulator, out, data, source::move);
    }

    private int copyFileRange(Emulator<?> emulator, Arguments arguments) {
        AndroidFileIO in = files.get(arguments.getInt(0));
        AndroidFileIO out = files.get(arguments.getInt(2));
        if (in == null || out == null) {
            return -UnixEmulator.EBADF;
        }
        if (arguments.getInt(5) != 0) { // flags
            return -UnixEmulator.EINVAL;
        }
        if (in instanceof DirectoryFileIO || out instanceof DirectoryFileIO) {
            return -UnixEmulator.EISDIR;
        }
        if (!isRegular(emulator, in) || !isRegular(emulator, out)) {
            return -UnixEmulator.EINVAL;
        }
        if (getAccessMode(emulator, out) == IOConstants.O_RDONLY || getAccessMode(emulator, in) == IOConstants.O_WRONLY || isAppending(emulator, out)) {
            return -UnixEmulator.EBADF;
        }
        Source source = new Source(emulator, arguments.getInt(0), arguments.getOptionalPointer(1), true);
        Source target = new Source(emulator, arguments.getInt(2), arguments.getOptionalPointer(3), true);
        if (source.start < 0 || target.start < 0) {
            return -UnixEmulator.EINVAL;
        }
        long count = arguments.getLong(4);
        boolean overlaps = source.start < target.start + count && target.start < source.start + count;
        if (in.getInode(emulator) == out.getInode(emulator) && overlaps) {
            return -UnixEmulator.EINVAL;
        }
        byte[] data = source.read(count);
        int written = data.length == 0 ? 0 : handler.pwrite(emulator, out, data, target.start);
        source.move(written);
        target.move(written);
        return written;
    }

    private int readVector(Emulator<?> emulator, Arguments arguments, long offset) {
        int fd = arguments.getInt(0);
        int count = arguments.getInt(2);
        Pointer vector = arguments.getArray(1, count);
        ToIntFunction<Pointer> read = buffer -> handler.pread(emulator, fd, buffer, AndroidSyscallHandler.getCapacity(emulator, vector, count), offset);
        return AndroidSyscallHandler.scatter(emulator, vector, count, read);
    }

    private int writeVector(Emulator<?> emulator, Arguments arguments, long offset) {
        AndroidFileIO file = files.get(arguments.getInt(0));
        int count = arguments.getInt(2);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        if (offset < 0) {
            return -UnixEmulator.EINVAL;
        }
        return handler.pwrite(emulator, file, AndroidSyscallHandler.gather(emulator, arguments.getArray(1, count), count), offset);
    }

    private static final int RWF_HIPRI = 1;
    private static final int RWF_DSYNC = 2;
    private static final int RWF_SYNC = 4;

    /**
     * @param call for flags that change nothing here, where no write has to wait for a disk
     */
    private int withFlags(Arguments arguments, IntSupplier call) {
        int flags = arguments.getInt(5);
        if ((flags & ~(RWF_HIPRI | RWF_DSYNC | RWF_SYNC)) != 0) {
            log.warn("preadv2 and pwritev2 fail with EOPNOTSUPP for flags that the file system does not have: flags=0x{}", Integer.toHexString(flags));
            return -UnixEmulator.EOPNOTSUPP;
        }
        return call.getAsInt();
    }

    private static boolean isAtPosition(Arguments arguments) {
        return arguments.getWide(3, 3) == -1;
    }

    private static final int POSIX_FADV_NOREUSE = 5; // the last one

    /**
     * What a call says about a range of a file, or wants to be done with it at once, changes nothing here.
     *
     * @param advice of fadvise, 0 for another call
     */
    private int checkRange(Emulator<?> emulator, int fd, int advice) {
        AndroidFileIO file = files.get(fd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        if (file.lseek(0, FileIO.SEEK_CUR) == -UnixEmulator.ESPIPE) {
            return -UnixEmulator.ESPIPE;
        }
        return advice < 0 || advice > POSIX_FADV_NOREUSE ? -UnixEmulator.EINVAL : 0;
    }

    private int readAhead(Emulator<?> emulator, int fd) {
        AndroidFileIO file = files.get(fd);
        if (file == null || getAccessMode(emulator, file) == IOConstants.O_WRONLY) {
            return -UnixEmulator.EBADF;
        }
        return isRegular(emulator, file) ? 0 : -UnixEmulator.EINVAL;
    }

    private static final int STATX_BASIC_STATS = 0x7ff;
    private static final int STATX_RESERVED = 0x80000000;
    private static final int STATX_SIZE = 256;

    private int getStatus(AndroidEmulator emulator, Arguments arguments) {
        int dirfd = arguments.getInt(0);
        Pointer pathname = arguments.getPointer(1);
        int flags = arguments.getInt(2);
        Pointer buffer = arguments.getPointer(4);
        boolean invalid = (flags & ~(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH | AT_STATX_SYNC_TYPE)) != 0;
        if (invalid || (flags & AT_STATX_SYNC_TYPE) == AT_STATX_SYNC_TYPE || (arguments.getInt(3) & STATX_RESERVED) != 0) {
            return -UnixEmulator.EINVAL;
        }
        AndroidFileIO file;
        if ((flags & AT_EMPTY_PATH) != 0 && pathname.getString(0).isEmpty()) {
            file = files.get(dirfd);
            if (file == null) {
                return -UnixEmulator.EBADF;
            }
        } else {
            String path = handler.getPath(emulator, dirfd, pathname);
            if (path == null) {
                return -1;
            }
            FileResult<AndroidFileIO> result = handler.lookup(emulator, path, (flags & AT_SYMLINK_NOFOLLOW) == 0);
            if (!result.isSuccess()) {
                return -result.errno;
            }
            file = result.io;
        }
        Stat64 stat = new Stat64(buffer); // which is smaller than what comes there next
        int ret = file.fstat(emulator, stat);
        if (ret == 0) {
            writeStatus(buffer, stat);
        }
        return ret;
    }

    private static void writeStatus(Pointer buffer, Stat64 stat) {
        buffer.setMemory(0, STATX_SIZE, (byte) 0);
        buffer.setInt(0, STATX_BASIC_STATS); // stx_mask: what there is
        buffer.setInt(4, stat.st_blksize);
        buffer.setInt(16, stat.st_nlink);
        buffer.setInt(20, stat.st_uid);
        buffer.setInt(24, stat.st_gid);
        buffer.setShort(28, (short) stat.st_mode);
        buffer.setLong(32, stat.st_ino);
        buffer.setLong(40, stat.st_size);
        buffer.setLong(48, stat.st_blocks);
        writeTime(buffer, 64, stat.st_atim);
        writeTime(buffer, 96, stat.st_ctim); // after stx_btime, which there is none of
        writeTime(buffer, 112, stat.st_mtim);
        writeDevice(buffer, 128, stat.st_rdev);
        writeDevice(buffer, 136, stat.st_dev);
    }

    private static void writeTime(Pointer buffer, long offset, TimeSpec64 time) {
        buffer.setLong(offset, time.tv_sec);
        buffer.setInt(offset + 8, (int) time.tv_nsec);
    }

    private static void writeDevice(Pointer buffer, long offset, long device) {
        buffer.setInt(offset, (int) (device >> 8 & 0xfff)); // the major number
        buffer.setInt(offset + 4, (int) (device & 0xff | device >> 12 & 0xfff00));
    }

    private int checkAccess(AndroidEmulator emulator, Arguments arguments) {
        int dirfd = arguments.getInt(0);
        Pointer pathname = arguments.getPointer(1);
        int flags = arguments.getInt(3);
        if ((flags & ~(AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0) {
            return -UnixEmulator.EINVAL;
        }
        if ((flags & AT_EMPTY_PATH) != 0 && pathname.getString(0).isEmpty()) {
            return files.containsKey(dirfd) ? 0 : -UnixEmulator.EBADF;
        }
        String path = handler.getPath(emulator, dirfd, pathname);
        if (path == null) {
            return -1;
        }
        if ((flags & AT_SYMLINK_NOFOLLOW) != 0 && emulator.getFileSystem().getLink(path) != null) {
            return 0; // anybody may do anything with a link itself
        }
        return handler.faccessat(emulator, path, arguments.getInt(2));
    }

    private static final int CLOSE_RANGE_UNSHARE = 2;
    private static final int CLOSE_RANGE_CLOEXEC = 4;

    private int closeRange(Emulator<?> emulator, Arguments arguments) {
        long first = arguments.getInt(0) & 0xffffffffL;
        long last = arguments.getInt(1) & 0xffffffffL;
        int flags = arguments.getInt(2);
        if (first > last || (flags & ~(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC)) != 0) {
            return -UnixEmulator.EINVAL;
        }
        for (int fd : new ArrayList<>(files.keySet())) {
            if (fd < first || fd > last) {
                continue;
            }
            if ((flags & CLOSE_RANGE_CLOEXEC) == 0) {
                handler.close(emulator, fd);
            } else {
                handler.setCloseOnExec(fd, true);
            }
        }
        return 0;
    }

    private int createMemoryFile(AndroidEmulator emulator, Arguments arguments) {
        String name = arguments.getPointer(0).getString(0);
        int flags = arguments.getInt(1);
        AndroidFileIO file = MemoryFileIO.create(name, flags);
        if (file == null) {
            return -UnixEmulator.EINVAL;
        }
        file.onOpen(emulator);
        return handler.openFile(emulator, file, "memfd_create(" + name + ")", MemoryFileIO.getOpenFlags(flags));
    }

    private static final int S_IFMT = 0xf000;

    /**
     * On the host it is an empty file, whatever it is for the guest.
     */
    private int makeNode(AndroidEmulator emulator, int dirfd, Pointer pathname, int mode) {
        String path = handler.getPath(emulator, dirfd, pathname);
        if (path == null) {
            return -1;
        }
        if (handler.lookup(emulator, path, false).isSuccess()) {
            return -UnixEmulator.EEXIST;
        }
        int type = mode & S_IFMT;
        if (type != 0 && type != IO.S_IFREG && type != IO.S_IFSOCK && type != IO.S_IFIFO) {
            log.warn("mknod makes no file of the type 0x{} and fails with EPERM: path={}, LR={}", Integer.toHexString(type), path, emulator.getContext().getLRPointer());
            return -UnixEmulator.EPERM;
        }
        int fd = handler.open(emulator, path, IOConstants.O_CREAT | IOConstants.O_EXCL | IOConstants.O_WRONLY, mode);
        if (fd < 0) {
            return fd;
        }
        Inode inode = handler.getFileIO(fd).getInode(emulator);
        if (type == IO.S_IFSOCK) {
            inode.makeSocket(null);
        } else if (type == IO.S_IFIFO) {
            inode.makePipe();
        }
        return handler.close(emulator, fd);
    }

}
