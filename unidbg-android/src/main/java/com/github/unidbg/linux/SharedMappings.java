package com.github.unidbg.linux;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.linux.file.SimpleFileIO;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

/**
 * The files mapped with MAP_SHARED, whose memory and content are the same on Linux. A store to the memory is no call here:
 * what changed is written to the file when it can matter, which is when the guest calls msync or munmap, when it reads,
 * writes or maps the file, and when the emulator is closed. What the guest writes to the file goes to the memory.
 */
final class SharedMappings {

    private static final class Mapping {
        final Backend backend;
        final File file;
        /**
         * Open as long as the file is mapped, which it stays when the guest unlinks or renames it.
         */
        final RandomAccessFile io;
        final long offset;
        final long base;
        final int size;
        /**
         * What memory and file had in common last, null when the file was opened to be read only.
         */
        byte[] content;

        Mapping(Backend backend, File file, RandomAccessFile io, long offset, long base, int size, byte[] content) {
            this.backend = backend;
            this.file = file;
            this.io = io;
            this.offset = offset;
            this.base = base;
            this.size = size;
            this.content = content;
        }

        private boolean overlaps(long begin, long end) {
            return begin < base + size && end > base;
        }

        /**
         * @return how much of the mapping lies within the file, which a store behind it does not make longer.
         */
        private int getFileSize() throws IOException {
            return (int) Math.max(0, Math.min(size, io.length() - offset));
        }

        void writeToFile() {
            if (content == null) {
                return;
            }
            byte[] memory = backend.mem_read(base, size);
            try {
                int length = getFileSize();
                for (int i = nextDifference(memory, content, 0, length); i < length; ) {
                    int end = nextEqual(memory, content, i, length);
                    io.seek(offset + i);
                    io.write(memory, i, end - i);
                    i = nextDifference(memory, content, end, length);
                }
            } catch (IOException e) {
                throw new IllegalStateException("write back " + file, e);
            }
            content = memory;
        }

        void readFromFile() {
            byte[] memory = backend.mem_read(base, size);
            byte[] data = memory.clone();
            int length;
            try {
                length = getFileSize();
                io.seek(offset);
                io.readFully(data, 0, length);
            } catch (IOException e) {
                throw new IllegalStateException("read " + file, e);
            }
            for (int i = nextDifference(memory, data, 0, length); i < length; ) {
                int end = nextEqual(memory, data, i, length);
                byte[] changed = new byte[end - i];
                System.arraycopy(data, i, changed, 0, changed.length);
                backend.mem_write(base + i, changed);
                i = nextDifference(memory, data, end, length);
            }
            if (content != null) {
                content = data;
            }
        }

        void closeFile() {
            try {
                io.close();
            } catch (IOException e) {
                throw new IllegalStateException("close " + file, e);
            }
        }

        private static int nextDifference(byte[] a, byte[] b, int i, int length) {
            while (i < length && a[i] == b[i]) {
                i++;
            }
            return i;
        }

        private static int nextEqual(byte[] a, byte[] b, int i, int length) {
            while (i < length && a[i] != b[i]) {
                i++;
            }
            return i;
        }

        Mapping part(long begin, long end) {
            byte[] content = null;
            if (this.content != null) {
                content = new byte[(int) (end - begin)];
                System.arraycopy(this.content, (int) (begin - base), content, 0, content.length);
            }
            return new Mapping(backend, file, io, offset + (begin - base), begin, (int) (end - begin), content);
        }
    }

    private final List<Mapping> mappings = new ArrayList<>();

    /**
     * @param size     of whole pages
     * @param writable whether the file was opened to be written
     */
    void add(Backend backend, FileIO io, boolean writable, long offset, long base, int size) {
        if (io instanceof SimpleFileIO) {
            File file = ((SimpleFileIO) io).getHostFile();
            try {
                mappings.add(new Mapping(backend, file, new RandomAccessFile(file, writable ? "rw" : "r"), offset, base, size, writable ? backend.mem_read(base, size) : null));
            } catch (FileNotFoundException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    /**
     * Call before the guest reads, writes or maps a file.
     *
     * @return whether the file is mapped
     */
    boolean writeToFile(FileIO io) {
        if (mappings.isEmpty() || !(io instanceof SimpleFileIO)) {
            return false;
        }
        File file = ((SimpleFileIO) io).getHostFile();
        boolean mapped = false;
        for (Mapping mapping : mappings) {
            if (mapping.file.equals(file)) {
                mapping.writeToFile();
                mapped = true;
            }
        }
        return mapped;
    }

    /**
     * Call after the guest wrote a file.
     */
    void readFromFile(FileIO io) {
        File file = ((SimpleFileIO) io).getHostFile();
        for (Mapping mapping : mappings) {
            if (mapping.file.equals(file)) {
                mapping.readFromFile();
            }
        }
    }

    void writeToFile(long begin, long end) {
        for (Mapping mapping : mappings) {
            if (mapping.overlaps(begin, end)) {
                mapping.writeToFile();
            }
        }
    }

    /**
     * Call when the emulator is closed.
     */
    void close() {
        for (Mapping mapping : mappings) {
            mapping.writeToFile();
        }
        for (Mapping mapping : mappings) {
            mapping.closeFile(); // the parts of a mapping share it
        }
        mappings.clear();
    }

    /**
     * Takes away the part of the mappings that is there, with the file still open.
     */
    private List<Mapping> remove(long begin, long end) {
        List<Mapping> removed = new ArrayList<>();
        List<Mapping> parts = new ArrayList<>();
        for (Iterator<Mapping> iterator = mappings.iterator(); iterator.hasNext(); ) {
            Mapping mapping = iterator.next();
            if (!mapping.overlaps(begin, end)) {
                continue;
            }
            mapping.writeToFile();
            iterator.remove();
            removed.add(mapping.part(Math.max(begin, mapping.base), Math.min(end, mapping.base + mapping.size)));
            if (mapping.base < begin) {
                parts.add(mapping.part(mapping.base, begin));
            }
            if (mapping.base + mapping.size > end) {
                parts.add(mapping.part(end, mapping.base + mapping.size));
            }
        }
        mappings.addAll(parts);
        return removed;
    }

    /**
     * Call before memory is unmapped.
     */
    void unmap(long begin, long end) {
        for (Mapping mapping : remove(begin, end)) {
            if (mappings.stream().noneMatch(other -> other.io == mapping.io)) {
                mapping.closeFile();
            }
        }
    }

    /**
     * What mremap moves.
     */
    interface Moved {
        /**
         * Maps the file at the new address, which has anonymous memory of whole pages.
         */
        void to(long base, int size);
    }

    /**
     * Call before mremap unmaps memory.
     *
     * @return null when no file is mapped there
     */
    Moved move(long begin, long end) {
        List<Mapping> removed = remove(begin, end);
        if (removed.isEmpty()) {
            return null;
        }
        Mapping mapping = removed.get(0); // mremap takes a single one
        return (base, size) -> {
            Mapping moved = new Mapping(mapping.backend, mapping.file, mapping.io, mapping.offset, base, size, mapping.content);
            moved.readFromFile();
            mappings.add(moved);
        };
    }
}
