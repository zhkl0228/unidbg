package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.OpenFile;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.linux.file.SimpleFileIO;

import java.io.IOException;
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
        final Inode inode;
        /**
         * That of the descriptor, open as long as the file is mapped.
         */
        final OpenFile io;
        final long offset;
        final long base;
        final int size;
        /**
         * What memory and file had in common last, null when the file was opened to be read only.
         */
        byte[] content;

        Mapping(Backend backend, Inode inode, OpenFile io, long offset, long base, int size, byte[] content) {
            this.backend = backend;
            this.inode = inode;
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
                    io.write(memory, i, end - i, offset + i);
                    i = nextDifference(memory, content, end, length);
                }
            } catch (IOException e) {
                throw new IllegalStateException("write back " + io, e);
            }
            content = memory;
        }

        void readFromFile() {
            byte[] memory = backend.mem_read(base, size);
            byte[] data = memory.clone();
            int length;
            try {
                length = getFileSize();
                io.readFully(data, 0, length, offset);
            } catch (IOException e) {
                throw new IllegalStateException("read " + io, e);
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
                throw new IllegalStateException("close " + io, e);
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
            return new Mapping(backend, inode, io.share(), offset + (begin - base), begin, (int) (end - begin), content);
        }
    }

    private final List<Mapping> mappings = new ArrayList<>();

    /**
     * @param size     of whole pages
     * @param writable whether the file was opened to be written
     */
    void add(Emulator<?> emulator, FileIO io, boolean writable, long offset, long base, int size) {
        if (io instanceof SimpleFileIO) {
            SimpleFileIO file = (SimpleFileIO) io;
            Backend backend = emulator.getBackend();
            mappings.add(new Mapping(backend, file.getInode(emulator), file.shareOpenFile(), offset, base, size, writable ? backend.mem_read(base, size) : null));
        }
    }

    /**
     * Call before the guest reads, writes or maps a file.
     *
     * @return whether the file is mapped
     */
    boolean writeToFile(Emulator<?> emulator, FileIO io) {
        if (mappings.isEmpty() || !(io instanceof SimpleFileIO)) {
            return false;
        }
        Inode inode = ((SimpleFileIO) io).getInode(emulator);
        boolean mapped = false;
        for (Mapping mapping : mappings) {
            if (mapping.inode == inode) {
                mapping.writeToFile();
                mapped = true;
            }
        }
        return mapped;
    }

    /**
     * Call after the guest wrote a file.
     */
    void readFromFile(Emulator<?> emulator, FileIO io) {
        Inode inode = ((SimpleFileIO) io).getInode(emulator);
        for (Mapping mapping : mappings) {
            if (mapping.inode == inode) {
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
            mapping.closeFile();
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
            mapping.closeFile(); // the parts have it open
        }
        mappings.addAll(parts);
        return removed;
    }

    /**
     * Call before memory is unmapped.
     */
    void unmap(long begin, long end) {
        for (Mapping mapping : remove(begin, end)) {
            mapping.closeFile();
        }
    }

    boolean contains(long address) {
        for (Mapping mapping : mappings) {
            if (mapping.overlaps(address, address + 1)) {
                return true;
            }
        }
        return false;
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
            Mapping moved = new Mapping(mapping.backend, mapping.inode, mapping.io, mapping.offset, base, size, mapping.content);
            moved.readFromFile();
            mappings.add(moved);
        };
    }
}
