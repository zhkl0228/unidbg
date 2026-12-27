package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.FileEvents;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.linux.file.LinkFileIO;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.Syscall;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * The extended attributes of files, which last as long as the emulator does. There are only those that the guest set: which
 * label SELinux gives a file on a device is not known here.
 */
final class ExtendedAttributes {

    private static final Logger log = LoggerFactory.getLogger(ExtendedAttributes.class);

    private static final int XATTR_CREATE = 1;
    private static final int XATTR_REPLACE = 2;
    private static final int XATTR_NAME_MAX = 255;
    private static final int XATTR_SIZE_MAX = 0x10000;

    private static final String USER = "user.", TRUSTED = "trusted.";
    private static final String[] NAMESPACES = {USER, TRUSTED, "security.", "system."};

    /**
     * The file that a call has as its first argument.
     */
    private interface Finder {
        FileResult<AndroidFileIO> find(AndroidEmulator emulator, Arguments arguments);
    }

    private interface Action {
        int run(AndroidFileIO file, Inode inode, Arguments arguments);
    }

    private final AndroidSyscallHandler handler;

    ExtendedAttributes(AndroidSyscallHandler handler) {
        this.handler = handler;
    }

    /**
     * @param files the open ones by their descriptors
     */
    void addTo(Map<String, Syscall> calls, Map<Integer, AndroidFileIO> files) {
        add(calls, "", (emulator, arguments) -> find(emulator, arguments, true));
        add(calls, "l", (emulator, arguments) -> find(emulator, arguments, false));
        add(calls, "f", (emulator, arguments) -> {
            AndroidFileIO file = files.get(arguments.getInt(0));
            return file == null ? FileResult.failed(UnixEmulator.EBADF) : FileResult.success(file);
        });
    }

    /**
     * @param prefix of the names of the calls
     */
    private void add(Map<String, Syscall> calls, String prefix, Finder finder) {
        add(calls, prefix + "getxattr", finder, this::get);
        add(calls, prefix + "setxattr", finder, this::set);
        add(calls, prefix + "listxattr", finder, this::list);
        add(calls, prefix + "removexattr", finder, this::remove);
    }

    private void add(Map<String, Syscall> calls, String name, Finder finder, Action action) {
        calls.put(name, (emulator, arguments) -> {
            AndroidEmulator android = (AndroidEmulator) emulator;
            FileResult<AndroidFileIO> result = finder.find(android, arguments);
            if (!result.isSuccess()) {
                return -result.errno;
            }
            Inode inode = result.io.getInode(emulator);
            int ret = inode == null ? -UnixEmulator.EOPNOTSUPP : action.run(result.io, inode, arguments); // a pipe or a device
            if (log.isDebugEnabled()) {
                log.debug("{} file={}, ret={}, LR={}", name, result.io, ret, emulator.getContext().getLRPointer());
            }
            return ret;
        });
    }

    private FileResult<AndroidFileIO> find(AndroidEmulator emulator, Arguments arguments, boolean follow) {
        String path = handler.getPath(emulator, IO.AT_FDCWD, arguments.getPointer(0));
        return path == null ? FileResult.failed(emulator.getMemory().getLastErrno()) : handler.lookup(emulator, path, follow);
    }

    /**
     * @return 0, or the errno of a name that no file can have
     */
    private static int checkName(String name) {
        if (name.isEmpty() || name.length() > XATTR_NAME_MAX) {
            return UnixEmulator.ERANGE;
        }
        for (String namespace : NAMESPACES) {
            if (name.startsWith(namespace) && name.length() > namespace.length()) {
                return 0;
            }
        }
        return UnixEmulator.EOPNOTSUPP;
    }

    /**
     * @return whether nobody may give the file an attribute of that name: a link has none of a user, and those of root are for root
     */
    private boolean isForbidden(AndroidFileIO file, String name) {
        return name.startsWith(USER) && file instanceof LinkFileIO || name.startsWith(TRUSTED) && !handler.getCredentials().isRoot();
    }

    private int get(AndroidFileIO file, Inode inode, Arguments arguments) {
        String name = arguments.getPointer(1).getString(0);
        int errno = checkName(name);
        if (errno != 0) {
            return -errno;
        }
        byte[] value = isForbidden(file, name) ? null : inode.getAttributes().get(name);
        return value == null ? -UnixEmulator.ENODATA : give(value, arguments, 2);
    }

    /**
     * @param index of the argument with the buffer, before that with its size. With a size of 0 the guest asks for the length.
     */
    private static int give(byte[] data, Arguments arguments, int index) {
        long size = arguments.getLong(index + 1);
        if (size == 0) {
            return data.length;
        }
        if (size < data.length) {
            return -UnixEmulator.ERANGE;
        }
        if (data.length > 0) {
            arguments.getPointer(index).write(0, data, 0, data.length);
        }
        return data.length;
    }

    private int set(AndroidFileIO file, Inode inode, Arguments arguments) {
        String name = arguments.getPointer(1).getString(0);
        int size = arguments.getInt(3);
        int flags = arguments.getInt(4);
        if ((flags & ~(XATTR_CREATE | XATTR_REPLACE)) != 0) {
            return -UnixEmulator.EINVAL;
        }
        int errno = checkName(name);
        if (errno != 0) {
            return -errno;
        }
        if (Integer.compareUnsigned(size, XATTR_SIZE_MAX) > 0) {
            return -UnixEmulator.E2BIG;
        }
        if (isForbidden(file, name)) {
            return -UnixEmulator.EPERM;
        }
        boolean exists = inode.getAttributes().containsKey(name);
        if (exists && (flags & XATTR_CREATE) != 0) {
            return -UnixEmulator.EEXIST;
        }
        if (!exists && (flags & XATTR_REPLACE) != 0) {
            return -UnixEmulator.ENODATA;
        }
        Pointer value = arguments.getArray(2, size);
        change(file, inode, name, size == 0 ? new byte[0] : value.getByteArray(0, size));
        return 0;
    }

    private void change(AndroidFileIO file, Inode inode, String name, byte[] value) {
        inode.setAttribute(name, value);
        handler.watches.post(file, FileEvents.IN_ATTRIB);
    }

    private int list(AndroidFileIO file, Inode inode, Arguments arguments) {
        ByteArrayOutputStream names = new ByteArrayOutputStream();
        for (String name : inode.getAttributes().keySet()) {
            if (!isForbidden(file, name)) {
                byte[] data = name.getBytes(StandardCharsets.UTF_8);
                names.write(data, 0, data.length);
                names.write(0);
            }
        }
        return give(names.toByteArray(), arguments, 1);
    }

    private int remove(AndroidFileIO file, Inode inode, Arguments arguments) {
        String name = arguments.getPointer(1).getString(0);
        int errno = checkName(name);
        if (errno != 0) {
            return -errno;
        }
        if (isForbidden(file, name)) {
            return -UnixEmulator.EPERM;
        }
        if (!inode.getAttributes().containsKey(name)) {
            return -UnixEmulator.ENODATA;
        }
        change(file, inode, name, null);
        return 0;
    }

}
