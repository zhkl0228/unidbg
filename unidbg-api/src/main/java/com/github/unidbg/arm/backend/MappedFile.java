package com.github.unidbg.arm.backend;

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Platform;
import com.sun.jna.Pointer;
import com.sun.jna.WString;

import java.io.Closeable;
import java.io.File;

/**
 * A part of a file in the memory of the host, which reads each page when somebody first uses it. What is written there stays in this
 * memory, and the file as it is. A FileChannel maps one privately as well, but only if it may write to it, and gives the memory back
 * only when the garbage collector finds the buffer.
 */
final class MappedFile implements Closeable {

    private static final int ALIGNMENT = 0x10000; // where a view may begin on Windows, and a page of any other host

    private final File file;
    private final long begin; // of the mapping in the file
    private final long size;
    private final Pointer memory;
    /**
     * Where the host has the offset.
     */
    final long address;

    MappedFile(File file, long offset, long size) {
        if (offset < 0 || offset + size > file.length()) {
            throw new BackendException(file + " has 0x" + Long.toHexString(file.length()) + " bytes: offset=0x" + Long.toHexString(offset) + ", size=0x" + Long.toHexString(size));
        }
        this.file = file;
        this.begin = offset & -ALIGNMENT;
        this.size = offset - begin + size;
        this.memory = Platform.isWindows() ? mapOnWindows() : map();
        this.address = Pointer.nativeValue(memory) + offset - begin;
    }

    @Override
    public void close() {
        if (Platform.isWindows()) {
            check(Kernel32.INSTANCE.UnmapViewOfFile(memory), "UnmapViewOfFile");
        } else {
            check(Posix.INSTANCE.munmap(memory, size) == 0, "munmap");
        }
    }

    private void check(boolean done, String function) {
        if (!done) {
            throw new BackendException(function + " of " + file + " failed: errno=" + Native.getLastError() + ", offset=0x" + Long.toHexString(begin) + ", size=0x" + Long.toHexString(size));
        }
    }

    /**
     * Those of a host of 64 bits, where a size_t and an off_t are a long.
     */
    private interface Posix extends Library {
        Posix INSTANCE = Native.load(Platform.C_LIBRARY_NAME, Posix.class);

        int O_RDONLY = 0;
        int PROT_READ = 1, PROT_WRITE = 2;
        int MAP_PRIVATE = 2;
        long MAP_FAILED = -1;

        int open(String path, int flags);
        Pointer mmap(Pointer address, long length, int protection, int flags, int fd, long offset);
        int munmap(Pointer address, long length);
        int close(int fd);
    }

    private Pointer map() {
        int fd = Posix.INSTANCE.open(file.getPath(), Posix.O_RDONLY);
        check(fd >= 0, "open");
        try {
            Pointer memory = Posix.INSTANCE.mmap(null, size, Posix.PROT_READ | Posix.PROT_WRITE, Posix.MAP_PRIVATE, fd, begin);
            check(Pointer.nativeValue(memory) != Posix.MAP_FAILED, "mmap");
            return memory;
        } finally {
            Posix.INSTANCE.close(fd);
        }
    }

    private interface Kernel32 extends Library {
        Kernel32 INSTANCE = Native.load("kernel32", Kernel32.class);

        int GENERIC_READ = 0x80000000;
        int FILE_SHARE_READ = 1, FILE_SHARE_WRITE = 2, FILE_SHARE_DELETE = 4;
        int OPEN_EXISTING = 3;
        int PAGE_WRITECOPY = 8;
        int FILE_MAP_COPY = 1;
        long INVALID_HANDLE_VALUE = -1;

        Pointer CreateFileW(WString path, int access, int share, Pointer security, int disposition, int attributes, Pointer template);
        Pointer CreateFileMappingW(Pointer file, Pointer security, int protection, int sizeHigh, int sizeLow, WString name);
        Pointer MapViewOfFile(Pointer mapping, int access, int offsetHigh, int offsetLow, long size);
        boolean UnmapViewOfFile(Pointer address);
        boolean CloseHandle(Pointer handle);
    }

    /**
     * The view keeps the mapping, and that the file.
     */
    private Pointer mapOnWindows() {
        int share = Kernel32.FILE_SHARE_READ | Kernel32.FILE_SHARE_WRITE | Kernel32.FILE_SHARE_DELETE;
        Pointer handle = Kernel32.INSTANCE.CreateFileW(new WString(file.getPath()), Kernel32.GENERIC_READ, share, null, Kernel32.OPEN_EXISTING, 0, null);
        check(Pointer.nativeValue(handle) != Kernel32.INVALID_HANDLE_VALUE, "CreateFile");
        try {
            Pointer mapping = Kernel32.INSTANCE.CreateFileMappingW(handle, null, Kernel32.PAGE_WRITECOPY, 0, 0, null);
            check(mapping != null, "CreateFileMapping");
            try {
                Pointer memory = Kernel32.INSTANCE.MapViewOfFile(mapping, Kernel32.FILE_MAP_COPY, (int) (begin >>> 32), (int) begin, size);
                check(memory != null, "MapViewOfFile");
                return memory;
            } finally {
                Kernel32.INSTANCE.CloseHandle(mapping);
            }
        } finally {
            Kernel32.INSTANCE.CloseHandle(handle);
        }
    }

}
