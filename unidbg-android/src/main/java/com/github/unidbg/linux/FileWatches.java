package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.file.AbstractFileIO;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.FileEvents;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.file.linux.LinuxFileSystem;
import com.github.unidbg.linux.file.DirectoryFileIO;
import com.github.unidbg.linux.file.InotifyFD;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.Syscall;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;

/**
 * The calls of inotify, which tells what happens to files. Here only the guest does something with them.
 */
final class FileWatches {

    private static final Logger log = LoggerFactory.getLogger(FileWatches.class);

    private static final int IN_ONLYDIR = 0x1000000;
    private static final int IN_DONT_FOLLOW = 0x2000000;
    private static final int IN_MASK_CREATE = 0x10000000;
    private static final int IN_MASK_ADD = 0x20000000;
    private static final int IN_ONESHOT = 0x80000000;
    private static final int ALL_BITS = 0xfff | 0xe000 | IN_ONLYDIR | IN_DONT_FOLLOW | FileEvents.IN_EXCL_UNLINK | IN_MASK_CREATE | IN_MASK_ADD | 0x40000000 | IN_ONESHOT;

    private final AndroidSyscallHandler handler;
    private final Map<Integer, AndroidFileIO> files;
    private AndroidEmulator emulator; // null as long as the guest does not use inotify

    FileWatches(AndroidSyscallHandler handler, Map<Integer, AndroidFileIO> files) {
        this.handler = handler;
        this.files = files;
    }

    void addTo(Map<String, Syscall> calls) {
        calls.put("inotify_init", (emulator, arguments) -> create((AndroidEmulator) emulator, 0));
        calls.put("inotify_init1", (emulator, arguments) -> create((AndroidEmulator) emulator, arguments.getInt(0)));
        calls.put("inotify_add_watch", (emulator, arguments) -> add((AndroidEmulator) emulator, arguments));
        calls.put("inotify_rm_watch", (emulator, arguments) -> remove(arguments));
    }

    private FileEvents getEvents() {
        return ((LinuxFileSystem) emulator.getFileSystem()).getEvents();
    }

    private int create(AndroidEmulator emulator, int flags) {
        if ((flags & ~(IOConstants.O_NONBLOCK | IOConstants.O_CLOEXEC)) != 0) {
            return -UnixEmulator.EINVAL;
        }
        this.emulator = emulator;
        getEvents().setOpenFiles(inode -> files.values().stream().anyMatch(file -> file.getInode(emulator) == inode));
        return handler.openFile(emulator, new InotifyFD(getEvents(), flags & IOConstants.O_NONBLOCK), "inotify_init", flags);
    }

    private int add(AndroidEmulator emulator, Arguments arguments) {
        AndroidFileIO file = files.get(arguments.getInt(0));
        int mask = arguments.getInt(2);
        if ((mask & ALL_BITS) == 0) {
            return -UnixEmulator.EINVAL;
        }
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        if (!(file instanceof InotifyFD) || (mask & IN_MASK_ADD) != 0 && (mask & IN_MASK_CREATE) != 0) {
            return -UnixEmulator.EINVAL;
        }
        String path = handler.getPath(emulator, IO.AT_FDCWD, arguments.getPointer(1));
        if (path == null) {
            return -emulator.getMemory().getLastErrno();
        }
        FileResult<AndroidFileIO> result = handler.lookup(emulator, path, (mask & IN_DONT_FOLLOW) == 0);
        if (!result.isSuccess()) {
            return -result.errno;
        }
        if ((mask & IN_ONLYDIR) != 0 && !(result.io instanceof DirectoryFileIO)) {
            return -UnixEmulator.ENOTDIR;
        }
        Inode inode = result.io.getInode(emulator);
        if (inode == null) {
            log.warn("There will be no events of what inotify watches there: path={}, file={}, mask=0x{}, LR={}", path, result.io, Integer.toHexString(mask), emulator.getContext().getLRPointer());
            inode = ((LinuxFileSystem) emulator.getFileSystem()).getInode(path);
        }
        InotifyFD inotify = (InotifyFD) file;
        int watch = inotify.findWatch(inode);
        if (watch != 0 && (mask & IN_MASK_CREATE) != 0) {
            return -UnixEmulator.EEXIST;
        }
        if (watch == 0) {
            watch = inotify.addWatch(inode, mask);
        } else {
            inotify.changeWatch(watch, mask, (mask & IN_MASK_ADD) != 0);
        }
        if (log.isDebugEnabled()) {
            log.debug("inotify_add_watch path={}, mask=0x{}, watch={}, LR={}", path, Integer.toHexString(mask), watch, emulator.getContext().getLRPointer());
        }
        return watch;
    }

    private int remove(Arguments arguments) {
        AndroidFileIO file = files.get(arguments.getInt(0));
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        return file instanceof InotifyFD && ((InotifyFD) file).removeWatch(arguments.getInt(1)) ? 0 : -UnixEmulator.EINVAL;
    }

    /**
     * Tells of what the guest does with a file that it has open.
     */
    void post(AndroidFileIO file, int event) {
        if (emulator == null) {
            return;
        }
        Inode inode = file.getInode(emulator);
        if (inode != null) {
            getEvents().post(inode, event);
        }
    }

    /**
     * The last descriptor of a file is closed.
     */
    void onClosed(AndroidFileIO file) {
        if (emulator == null || (file.fcntl(emulator, AbstractFileIO.F_GETFL, 0) & IOConstants.O_PATH) != 0) {
            return;
        }
        boolean writable = FileCalls.getAccessMode(emulator, file) != IOConstants.O_RDONLY;
        post(file, writable ? FileEvents.IN_CLOSE_WRITE : FileEvents.IN_CLOSE_NOWRITE);
        getEvents().checkDeleted(file.getInode(emulator));
    }

}
