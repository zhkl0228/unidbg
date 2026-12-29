package com.github.unidbg.unix;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.BaseInode;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.OpenFile;
import com.github.unidbg.unix.file.SharedFile;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.function.IntSupplier;

/**
 * The files mapped with MAP_SHARED, whose memory and content are the same on a device. So they are for a file that is in memory
 * here too, see {@link OpenFile#isInMemory()}. With another one a store to the memory is no call here: what changed is written to
 * the file when it can matter, which is when the guest calls msync or munmap, when it reads, writes or maps the file, and when the
 * emulator is closed. What the guest writes to the file goes to the memory.
 */
public final class SharedMappings {

    private static final class Mapping {
        final Emulator<?> emulator;
        final BaseInode inode;
        /**
         * That of the descriptor, open as long as the file is mapped.
         */
        final OpenFile io;
        final long offset;
        final long base;
        final int size;
        /**
         * Not when the file was opened to be read only.
         */
        final boolean writable;
        /**
         * What memory and file had in common last, null when nothing stored there gets to the file, or all of it at once.
         */
        byte[] content;

        Mapping(Emulator<?> emulator, BaseInode inode, OpenFile io, long offset, long base, int size, boolean writable, byte[] content) {
            this.emulator = emulator;
            this.inode = inode;
            this.io = io;
            this.offset = offset;
            this.base = base;
            this.size = size;
            this.writable = writable;
            this.content = content;
            if (writable) {
                inode.countWritableMapping(1);
            }
        }

        private boolean overlaps(long begin, long end) {
            return begin < base + size && end > base;
        }

        /**
         * Has the guest have the memory of the file where it has nothing mapped.
         */
        void mapMemory(long begin, long end, int prot) {
            io.map(emulator.getBackend(), begin, end - begin, prot, offset + (begin - base));
        }

        /**
         * @return how much of the mapping lies within the file, which a store behind it does not make longer.
         */
        private int getFileSize() throws IOException {
            return (int) Math.max(0, Math.min(size, io.length() - offset));
        }

        /**
         * @return whether the guest had stored something to the memory
         */
        boolean writeToFile() {
            if (content == null) {
                return false;
            }
            boolean changed = false;
            byte[] memory = emulator.getBackend().mem_read(base, size);
            try {
                int length = getFileSize();
                for (int i = nextDifference(memory, content, 0, length); i < length; ) {
                    int end = nextEqual(memory, content, i, length);
                    io.write(memory, i, end - i, offset + i);
                    changed = true;
                    i = nextDifference(memory, content, end, length);
                }
            } catch (IOException e) {
                throw new IllegalStateException("write back " + io, e);
            }
            content = memory;
            return changed;
        }

        void readFromFile() {
            if (io.isInMemory()) {
                return;
            }
            Backend backend = emulator.getBackend();
            byte[] memory = backend.mem_read(base, size);
            byte[] data = memory.clone();
            int length;
            try {
                length = getFileSize();
                io.readFully(data, 0, length, offset);
            } catch (IOException e) {
                throw new IllegalStateException("read " + io, e);
            }
            Arrays.fill(data, length, size, (byte) 0); // what was stored behind the end is lost
            for (int i = nextDifference(memory, data, 0, size); i < size; ) {
                int end = nextEqual(memory, data, i, size);
                backend.mem_write(base + i, Arrays.copyOfRange(data, i, end));
                i = nextDifference(memory, data, end, size);
            }
            if (content != null) {
                content = data;
            }
        }

        void closeFile() {
            if (writable) {
                inode.countWritableMapping(-1);
            }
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
            return new Mapping(emulator, inode, io.share(), offset + (begin - base), begin, (int) (end - begin), writable, content);
        }
    }

    private final List<Mapping> mappings = new ArrayList<>(); // of the current process

    /**
     * @return gives this back what the current process has mapped now
     */
    public Runnable save() {
        List<Mapping> saved = new ArrayList<>(mappings);
        return () -> {
            mappings.clear();
            mappings.addAll(saved);
        };
    }

    /**
     * Call when a child has become current that has a copy of the memory of its parent: it has the files mapped for itself.
     */
    public void onForked() {
        mappings.replaceAll(mapping -> mapping.part(mapping.base, mapping.base + mapping.size));
    }

    /**
     * Call before another process than the current one gets the memory of the backend.
     */
    public void writeToFiles() {
        mappings.forEach(Mapping::writeToFile);
    }

    /**
     * Call when the current process has got the memory of the backend, for what others have written since.
     */
    public void readFromFiles() {
        mappings.forEach(Mapping::readFromFile);
    }

    /**
     * Maps a file with MAP_SHARED where nothing is mapped.
     *
     * @param size of whole pages
     * @param map  maps the content of the file, and returns 0 or a negative errno. Not called for a file that is in memory
     * @return 0, or a negative errno
     */
    public int map(Emulator<?> emulator, FileIO io, long offset, long base, int size, int prot, IntSupplier map) {
        if (!(io instanceof SharedFile)) {
            return map.getAsInt();
        }
        SharedFile file = (SharedFile) io;
        OpenFile openFile = file.shareOpenFile();
        boolean writable = file.checkMapping(true) == 0;
        byte[] content = null;
        if (!openFile.isInMemory()) {
            int error = map.getAsInt();
            if (error != 0) {
                throw new IllegalStateException("map " + io + ", errno=" + -error); // which has a file on the host
            }
            content = writable ? emulator.getBackend().mem_read(base, size) : null;
        }
        Mapping mapping = new Mapping(emulator, file.getInode(emulator), openFile, offset, base, size, writable, content);
        mappings.add(mapping);
        if (openFile.isInMemory()) {
            mapping.mapMemory(base, base + size, prot);
        }
        return 0;
    }

    /**
     * Call when the current process gets the memory of the backend, for a part of a mapping of a file that is in memory, where the
     * backend has nothing.
     */
    public void mapMemory(long begin, long end, int prot) {
        for (Mapping mapping : mappings) {
            if (mapping.overlaps(begin, end)) {
                mapping.mapMemory(begin, end, prot);
            }
        }
    }

    /**
     * @return whether mprotect refuses to let the guest write there, as the file was opened to be read only
     */
    public boolean isReadOnly(long begin, long end) {
        for (Mapping mapping : mappings) {
            if (!mapping.writable && mapping.overlaps(begin, end)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Call before the guest reads, writes or maps a file.
     *
     * @return whether the file is mapped
     */
    public boolean writeToFile(Emulator<?> emulator, FileIO io) {
        if (mappings.isEmpty() || !(io instanceof SharedFile)) {
            return false;
        }
        return writeToFile(((SharedFile) io).getInode(emulator));
    }

    /**
     * What is stored to one mapping of a file the others have from then on too.
     */
    private boolean writeToFile(BaseInode inode) {
        int count = 0;
        boolean changed = false;
        for (Mapping mapping : mappings) {
            if (mapping.inode == inode) {
                changed |= mapping.writeToFile();
                count++;
            }
        }
        if (changed && count > 1) {
            readFromFile(inode);
        }
        return count > 0;
    }

    /**
     * Call after the guest wrote a file, or changed its length.
     */
    private void readFromFile(BaseInode inode) {
        for (Mapping mapping : mappings) {
            if (mapping.inode == inode) {
                mapping.readFromFile();
            }
        }
    }

    /**
     * @param call writes to the file or changes its length, which its mappings have too
     */
    public int change(Emulator<?> emulator, FileIO file, IntSupplier call) {
        boolean mapped = writeToFile(emulator, file);
        int ret = call.getAsInt();
        if (mapped) {
            readFromFile(((SharedFile) file).getInode(emulator));
        }
        return ret;
    }

    /**
     * That of msync.
     */
    public void writeToFile(long begin, long end) {
        mappings.stream().filter(mapping -> mapping.overlaps(begin, end)).map(mapping -> mapping.inode).distinct().forEach(this::writeToFile);
    }

    /**
     * Call when the process ends, or the emulator is closed, while the backend has the memory of the process.
     */
    public void close() {
        writeToFiles();
        for (Mapping mapping : new ArrayList<>(mappings)) {
            if (mapping.io.isInMemory()) { // which goes away with the last one that has it open
                mapping.emulator.getMemory().munmap(mapping.base, mapping.size);
            }
        }
        mappings.forEach(Mapping::closeFile);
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
     * @param unmap takes the memory away from the guest
     */
    public void unmap(long begin, long end, Runnable unmap) {
        List<Mapping> removed = remove(begin, end);
        unmap.run();
        removed.forEach(Mapping::closeFile);
    }

    public boolean contains(long address) {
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
    public interface Moved {
        /**
         * Maps the file at the new address, which has anonymous memory of whole pages.
         */
        void to(long base, int size, int prot);
    }

    /**
     * Call before mremap unmaps memory.
     *
     * @return null when no file is mapped there
     */
    public Moved move(long begin, long end) {
        List<Mapping> removed = remove(begin, end);
        if (removed.isEmpty()) {
            return null;
        }
        Mapping mapping = removed.get(0); // mremap takes a single one
        return (base, size, prot) -> {
            Mapping moved = new Mapping(mapping.emulator, mapping.inode, mapping.io, mapping.offset, base, size, mapping.writable, mapping.content);
            if (moved.io.isInMemory()) {
                moved.emulator.getBackend().mem_unmap(base, size);
                moved.mapMemory(base, base + size, prot);
            } else {
                moved.readFromFile();
            }
            mappings.add(moved);
        };
    }
}
