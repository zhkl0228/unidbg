package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.AbstractFileIO;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.file.ios.RegularFileIO;
import com.github.unidbg.ios.file.SocketIO;
import com.github.unidbg.ios.kevent.KQueue;
import com.github.unidbg.ios.mach.FilePort;
import com.github.unidbg.ios.mach.MachPort;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.Syscall;
import com.sun.jna.Memory;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.security.SecureRandom;
import java.util.Collections;
import java.util.Map;

/**
 * Further calls for files.
 */
final class FileCalls {

    private static final Logger log = LoggerFactory.getLogger(FileCalls.class);

    private final DarwinSyscallHandler handler;
    private final Emulator<DarwinFileIO> emulator;
    private final Map<Integer, DarwinFileIO> files;

    FileCalls(DarwinSyscallHandler handler, Emulator<DarwinFileIO> emulator, Map<Integer, DarwinFileIO> files) {
        this.handler = handler;
        this.emulator = emulator;
        this.files = files;
    }

    void addTo(Map<String, Syscall> calls) {
        calls.put("sync", (emulator, arguments) -> 0);
        calls.put("fsync", (emulator, arguments) -> synchronize(arguments.getInt(0)));
        calls.put("fsync_nocancel", (emulator, arguments) -> synchronize(arguments.getInt(0)));
        calls.put("fdatasync", (emulator, arguments) -> synchronize(arguments.getInt(0)));
        for (String suffix : new String[]{"", "_nocancel"}) {
            calls.put("preadv" + suffix, (emulator, arguments) -> readVector(arguments));
            calls.put("pwritev" + suffix, (emulator, arguments) -> writeVector(arguments));
        }
        calls.put("sendfile", (emulator, arguments) -> sendFile(arguments));
        calls.put("mkfifo", (emulator, arguments) -> makeNode(DarwinSyscallHandler.AT_FDCWD, arguments, 0, IO.S_IFIFO));
        calls.put("mknod", (emulator, arguments) -> makeNode(DarwinSyscallHandler.AT_FDCWD, arguments, 0, 0));
        calls.put("mkfifoat", (emulator, arguments) -> makeNode(arguments.getInt(0), arguments, 1, IO.S_IFIFO));
        calls.put("mknodat", (emulator, arguments) -> makeNode(arguments.getInt(0), arguments, 1, 0));
        calls.put("fsctl", (emulator, arguments) -> handler.withPath(this.emulator, DarwinSyscallHandler.AT_FDCWD, 0, path -> {
            FileResult<DarwinFileIO> result = handler.lookup(this.emulator, path);
            return result.isSuccess() ? refuseControl(path, arguments) : -result.errno;
        }));
        calls.put("ffsctl", (emulator, arguments) -> {
            DarwinFileIO file = files.get(arguments.getInt(0));
            return file == null ? -UnixEmulator.EBADF : refuseControl(file, arguments);
        });
        calls.put("renameatx_np", (emulator, arguments) -> rename(arguments));
        calls.put("shm_unlink", (emulator, arguments) -> -UnixEmulator.ENOENT); // shm_open never makes any
        calls.put("fileport_makeport", (emulator, arguments) -> makePort(arguments));
        calls.put("fileport_makefd", (emulator, arguments) -> openPort(arguments));
        calls.put("getentropy", FileCalls::getEntropy);
    }

    static int getAccessMode(Emulator<?> emulator, FileIO file) {
        return file.fcntl(emulator, AbstractFileIO.F_GETFL, 0) & IOConstants.O_ACCMODE;
    }

    /**
     * No write has to wait for a disk.
     */
    private int synchronize(int fd) {
        DarwinFileIO file = files.get(fd);
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        return file.getInode(emulator) == null ? -UnixEmulator.EINVAL : 0;
    }

    /**
     * @param writes whether the call is to write, else it reads
     * @return 0, or a negative errno
     */
    private int checkVector(Arguments arguments, DarwinFileIO file, boolean writes) {
        if (file == null || getAccessMode(emulator, file) == (writes ? IOConstants.O_RDONLY : IOConstants.O_WRONLY)) {
            return -UnixEmulator.EBADF;
        }
        if (file.lseek(0, FileIO.SEEK_CUR) == -UnixEmulator.ESPIPE) {
            return -UnixEmulator.ESPIPE;
        }
        return !DarwinSyscallHandler.isBufferCount(arguments.getInt(2)) || arguments.getLong(3) < 0 ? -UnixEmulator.EINVAL : 0;
    }

    private int readVector(Arguments arguments) {
        DarwinFileIO file = files.get(arguments.getInt(0));
        int result = checkVector(arguments, file, false);
        if (result != 0) {
            return result;
        }
        int count = arguments.getInt(2);
        Pointer vector = arguments.getPointer(1);
        int capacity = DarwinSyscallHandler.getCapacity(emulator, vector, count);
        return DarwinSyscallHandler.scatter(emulator, vector, count, buffer -> handler.pread(emulator, file, buffer, capacity, arguments.getLong(3)));
    }

    private int writeVector(Arguments arguments) {
        DarwinFileIO file = files.get(arguments.getInt(0));
        int result = checkVector(arguments, file, true);
        return result != 0 ? result : handler.pwrite(emulator, file, DarwinSyscallHandler.gather(emulator, arguments.getPointer(1), arguments.getInt(2)), arguments.getLong(3));
    }

    /**
     * Sends a part of a file over a connection, with a header before and a trailer behind it.
     */
    private int sendFile(Arguments arguments) {
        DarwinFileIO file = files.get(arguments.getInt(0));
        DarwinFileIO target = files.get(arguments.getInt(1));
        long offset = arguments.getLong(2);
        if (file == null || target == null || getAccessMode(emulator, file) == IOConstants.O_WRONLY) {
            return -UnixEmulator.EBADF;
        }
        if (!(file instanceof RegularFileIO)) {
            return -DarwinSyscall.ENOTSUP;
        }
        if (!target.isSocket()) {
            return -UnixEmulator.ENOTSOCK;
        }
        SocketIO socket = (SocketIO) target;
        if (offset < 0 || arguments.getInt(5) != 0 || socket.hasMessages()) {
            return -UnixEmulator.EINVAL;
        }
        Pointer length = arguments.getPointer(3); // how much of the header and the file to send, 0 for all of it: then how much was sent
        Pointer parts = arguments.getOptionalPointer(4); // struct sf_hdtr
        byte[] header = getPart(parts, 0);
        byte[] trailer = getPart(parts, 16);
        long available = Math.max(((RegularFileIO) file).getLength() - offset, 0);
        long limit = length.getLong(0);
        int size = (int) (limit == 0 ? available : Math.min(available, Math.max(limit - header.length, 0)));
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        data.write(header, 0, header.length);
        if (size > 0) {
            Memory buffer = new Memory(size);
            data.write(buffer.getByteArray(0, handler.pread(emulator, file, buffer, size, offset)), 0, size);
        }
        data.write(trailer, 0, trailer.length);
        return handler.send(emulator, socket, data.toByteArray(), count -> length.setLong(0, count));
    }

    /**
     * @param offset of the buffers in the struct, null without any
     */
    private byte[] getPart(Pointer parts, int offset) {
        Pointer vector = parts == null ? null : parts.getPointer(offset);
        return vector == null ? new byte[0] : DarwinSyscallHandler.gather(emulator, vector, parts.getInt(offset + 8L));
    }

    /**
     * @param index of the path, which the mode follows
     * @param type  0 for that in the mode
     */
    private int makeNode(int dirfd, Arguments arguments, int index, int type) {
        int mode = arguments.getInt(index + 1);
        int nodeType = type == 0 ? mode & ~07777 : type;
        return handler.withPath(emulator, dirfd, index, path -> {
            if (handler.lookup(emulator, path, false).isSuccess()) {
                return -UnixEmulator.EEXIST;
            }
            if (nodeType != IO.S_IFIFO) {
                log.warn("mknod makes no file of the type 0x{} and fails with EPERM: path={}, LR={}", Integer.toHexString(nodeType), path, emulator.getContext().getLRPointer());
                return -UnixEmulator.EPERM;
            }
            int fd = handler.open(emulator, path, IOConstants.O_CREAT | IOConstants.O_EXCL | IOConstants.O_WRONLY, mode);
            if (fd < 0) {
                return fd;
            }
            files.get(fd).getInode(emulator).makePipe(handler.applyMask(mode & 07777));
            return handler.close(emulator, fd);
        });
    }

    private int refuseControl(Object target, Arguments arguments) {
        log.warn("The file system has no command 0x{}, and fsctl fails with ENOTTY: target={}, LR={}", Long.toHexString(arguments.getLong(1)), target, emulator.getContext().getLRPointer());
        return -UnixEmulator.ENOTTY;
    }

    private static final int RENAME_SWAP = 0x2;
    private static final int RENAME_EXCL = 0x4;

    private int rename(Arguments arguments) {
        int flags = arguments.getInt(4);
        if ((flags & ~(RENAME_SWAP | RENAME_EXCL)) != 0 || flags == (RENAME_SWAP | RENAME_EXCL)) {
            return -UnixEmulator.EINVAL;
        }
        if (flags == RENAME_SWAP) {
            return -DarwinSyscall.ENOTSUP; // as in HFS+
        }
        boolean fails = flags == RENAME_EXCL && handler.withPath(emulator, arguments.getInt(2), 3, path -> handler.lookup(emulator, path, false).isSuccess() ? 1 : 0) == 1;
        return fails ? -UnixEmulator.EEXIST : handler.renameat(emulator);
    }

    private int makePort(Arguments arguments) {
        DarwinFileIO file = files.get(arguments.getInt(0));
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        if (file instanceof KQueue) {
            return -UnixEmulator.EINVAL;
        }
        handler.keepFiles(Collections.singletonList(file));
        FilePort port = new FilePort(file, () -> handler.dropFiles(Collections.singletonList(file)));
        arguments.getPointer(1).setInt(0, handler.ports.copyOut(port.makeSend()));
        return 0;
    }

    private int openPort(Arguments arguments) {
        MachPort port = handler.ports.getPort(arguments.getInt(0));
        if (!(port instanceof FilePort)) {
            return -UnixEmulator.EINVAL;
        }
        int fd = handler.addFileIO(((FilePort) port).getFile());
        handler.setCloseOnExec(fd, true);
        return fd;
    }

    private static final int MAX_ENTROPY = 256;

    private static int getEntropy(Emulator<?> emulator, Arguments arguments) {
        long size = arguments.getLong(1);
        if (Long.compareUnsigned(size, MAX_ENTROPY) > 0) {
            return -UnixEmulator.EINVAL;
        }
        byte[] data = new byte[(int) size];
        new SecureRandom().nextBytes(data);
        arguments.getPointer(0).write(0, data, 0, data.length);
        return 0;
    }

}
