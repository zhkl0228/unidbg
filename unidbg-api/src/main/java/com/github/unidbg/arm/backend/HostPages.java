package com.github.unidbg.arm.backend;

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Platform;
import com.sun.jna.Pointer;
import com.sun.jna.WString;

import java.io.Closeable;
import java.io.File;

/**
 * Whole pages of the memory of the host, which stay where they are until they are closed: new ones, or a part of a file. The host
 * takes memory for a page when somebody first uses it.
 */
public final class HostPages implements Closeable {

    /**
     * Where a view may begin on Windows, and a page of any other host.
     */
    public static final int ALIGNMENT = 0x10000;

    private final String name; // for messages
    private final Pointer pages;
    private final long size;
    /**
     * Where the content begins, which is not with the first page when that of a file has another offset.
     */
    private final Pointer memory;

    private HostPages(String name, Pointer pages, long size, long offset) {
        this.name = name;
        this.pages = pages;
        this.size = size;
        this.memory = pages.share(offset);
    }

    /**
     * @param size a multiple of {@link #ALIGNMENT}
     * @return memory that is all zero
     */
    public static HostPages allocate(long size) {
        String name = "0x" + Long.toHexString(size) + " bytes";
        return new HostPages(name, Platform.isWindows() ? viewOnWindows(name, size) : allocate(name, size), size, 0);
    }

    /**
     * What is written to these pages stays in this memory, and the file as it is. A FileChannel maps one privately as well, but only
     * if it may write to it, and gives the memory back only when the garbage collector finds the buffer.
     */
    static HostPages map(File file, long offset, long size) {
        if (offset < 0 || offset + size > file.length()) {
            throw new BackendException(file + " has 0x" + Long.toHexString(file.length()) + " bytes: offset=0x" + Long.toHexString(offset) + ", size=0x" + Long.toHexString(size));
        }
        long begin = offset & -ALIGNMENT, length = offset - begin + size;
        String name = file + " from 0x" + Long.toHexString(begin) + " on, 0x" + Long.toHexString(length) + " bytes";
        return new HostPages(name, Platform.isWindows() ? viewOnWindows(name, file, begin, length) : map(name, file, begin, length), length, offset - begin);
    }

    public Pointer getMemory() {
        return memory;
    }

    @Override
    public void close() {
        if (Platform.isWindows()) {
            check(Kernel32.INSTANCE.UnmapViewOfFile(pages), "UnmapViewOfFile", name);
        } else {
            check(Posix.INSTANCE.munmap(pages, size) == 0, "munmap", name);
        }
    }

    private static void check(boolean done, String function, String name) {
        if (!done) {
            throw new BackendException(function + " of " + name + " failed: errno=" + Native.getLastError());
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
        int MAP_ANONYMOUS = Platform.isMac() ? 0x1000 : 0x20;
        int MAP_NORESERVE = Platform.isMac() ? 0x40 : 0x4000;
        long MAP_FAILED = -1;

        int open(String path, int flags);
        Pointer mmap(Pointer address, long length, int protection, int flags, int fd, long offset);
        int munmap(Pointer address, long length);
        int close(int fd);
    }

    private static Pointer map(String name, long size, int flags, int fd, long offset) {
        Pointer pages = Posix.INSTANCE.mmap(null, size, Posix.PROT_READ | Posix.PROT_WRITE, Posix.MAP_PRIVATE | flags, fd, offset);
        check(Pointer.nativeValue(pages) != Posix.MAP_FAILED, "mmap", name);
        return pages;
    }

    private static Pointer allocate(String name, long size) {
        return map(name, size, Posix.MAP_ANONYMOUS | Posix.MAP_NORESERVE, -1, 0);
    }

    private static Pointer map(String name, File file, long begin, long size) {
        int fd = Posix.INSTANCE.open(file.getPath(), Posix.O_RDONLY);
        check(fd >= 0, "open", name);
        try {
            return map(name, size, 0, fd, begin);
        } finally {
            Posix.INSTANCE.close(fd);
        }
    }

    private interface Kernel32 extends Library {
        Kernel32 INSTANCE = Native.load("kernel32", Kernel32.class);

        int GENERIC_READ = 0x80000000;
        int FILE_SHARE_READ = 1, FILE_SHARE_WRITE = 2, FILE_SHARE_DELETE = 4;
        int OPEN_EXISTING = 3;
        int PAGE_READWRITE = 4, PAGE_WRITECOPY = 8;
        int FILE_MAP_COPY = 1, FILE_MAP_WRITE = 2;
        long INVALID_HANDLE_VALUE = -1;

        Pointer CreateFileW(WString path, int access, int share, Pointer security, int disposition, int attributes, Pointer template);
        Pointer CreateFileMappingW(Pointer file, Pointer security, int protection, int sizeHigh, int sizeLow, WString name);
        Pointer MapViewOfFile(Pointer mapping, int access, int offsetHigh, int offsetLow, long size);
        boolean UnmapViewOfFile(Pointer address);
        boolean CloseHandle(Pointer handle);
    }

    /**
     * The view keeps the mapping, and that the file.
     *
     * @param mappingSize 0 for that of the file
     */
    private static Pointer viewOnWindows(String name, Pointer file, int protection, long mappingSize, int access, long begin, long size) {
        Pointer mapping = Kernel32.INSTANCE.CreateFileMappingW(file, null, protection, (int) (mappingSize >>> 32), (int) mappingSize, null);
        check(mapping != null, "CreateFileMapping", name);
        try {
            Pointer pages = Kernel32.INSTANCE.MapViewOfFile(mapping, access, (int) (begin >>> 32), (int) begin, size);
            check(pages != null, "MapViewOfFile", name);
            return pages;
        } finally {
            Kernel32.INSTANCE.CloseHandle(mapping);
        }
    }

    /**
     * New memory is a file mapping without a file there.
     */
    private static Pointer viewOnWindows(String name, long size) {
        return viewOnWindows(name, Pointer.createConstant(Kernel32.INVALID_HANDLE_VALUE), Kernel32.PAGE_READWRITE, size, Kernel32.FILE_MAP_WRITE, 0, size);
    }

    private static Pointer viewOnWindows(String name, File file, long begin, long size) {
        int share = Kernel32.FILE_SHARE_READ | Kernel32.FILE_SHARE_WRITE | Kernel32.FILE_SHARE_DELETE;
        Pointer handle = Kernel32.INSTANCE.CreateFileW(new WString(file.getPath()), Kernel32.GENERIC_READ, share, null, Kernel32.OPEN_EXISTING, 0, null);
        check(Pointer.nativeValue(handle) != Kernel32.INVALID_HANDLE_VALUE, "CreateFile", name);
        try {
            return viewOnWindows(name, handle, Kernel32.PAGE_WRITECOPY, 0, Kernel32.FILE_MAP_COPY, begin, size);
        } finally {
            Kernel32.INSTANCE.CloseHandle(handle);
        }
    }

}
