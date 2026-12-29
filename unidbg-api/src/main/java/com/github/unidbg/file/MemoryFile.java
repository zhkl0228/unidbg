package com.github.unidbg.file;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.HostPages;
import com.sun.jna.Pointer;

import java.util.Arrays;
import java.util.Map;
import java.util.NavigableMap;
import java.util.TreeMap;

/**
 * A file that no file system of the host has, only its memory. The guest gets this memory when it maps the file with MAP_SHARED: a
 * mapping has at once what is written to the file, or stored to another mapping of it, as on a device.
 */
public final class MemoryFile {

    private static final int MIN_SEGMENT_SIZE = 0x100000;

    /**
     * A part of the file that has memory, which stays where it is as long as the file is open: mappings have it. The other parts
     * are zero.
     */
    private static final class Segment {

        private final long end;
        private final HostPages pages;

        private Segment(long begin, long end) {
            this.end = end;
            this.pages = HostPages.allocate(end - begin);
        }

    }

    private interface Part {

        void visit(Pointer memory, long begin, long size);

    }

    private final String name;
    private final NavigableMap<Long, Segment> segments = new TreeMap<>(); // by where they begin
    private long allocated;
    private long length;
    private int users;

    public MemoryFile(String name) {
        this.name = name;
    }

    /**
     * @return the file with a position of its own. The memory is given back when all of them are closed
     */
    public OpenFile open() {
        users++;
        return new Opened(this);
    }

    public long getLength() {
        return length;
    }

    private static long roundUp(long offset) {
        return (offset + HostPages.ALIGNMENT - 1) & -HostPages.ALIGNMENT;
    }

    private void allocate(long begin, long end) {
        for (long position = begin & -HostPages.ALIGNMENT; position < end; ) {
            Map.Entry<Long, Segment> last = segments.floorEntry(position);
            if (last != null && last.getValue().end > position) {
                position = last.getValue().end;
                continue;
            }
            Long next = segments.higherKey(position);
            long size = Math.max(roundUp(end) - position, Math.max(allocated, MIN_SEGMENT_SIZE)); // for a file that gets longer bit by bit
            long segmentEnd = next == null ? position + size : Math.min(position + size, next);
            segments.put(position, new Segment(position, segmentEnd));
            allocated += segmentEnd - position;
            position = segmentEnd;
        }
    }

    private void forEachPart(long begin, long end, Part part) {
        for (Map.Entry<Long, Segment> entry : segments.entrySet()) {
            long segmentBegin = entry.getKey();
            long from = Math.max(begin, segmentBegin), to = Math.min(end, entry.getValue().end);
            if (from < to) {
                part.visit(entry.getValue().pages.getMemory().share(from - segmentBegin), from, to - from);
            }
        }
    }

    /**
     * What a mapping has stored behind the end does not become a part of the file when that gets longer.
     */
    private void setLength(long length) {
        forEachPart(Math.min(this.length, length), Math.max(this.length, length), (memory, begin, size) -> memory.clear(size));
        this.length = length;
    }

    private int read(byte[] buffer, int offset, int length, long position) {
        int count = (int) Math.min(length, this.length - position);
        if (length == 0) {
            return 0;
        }
        if (count <= 0) {
            return -1;
        }
        Arrays.fill(buffer, offset, offset + count, (byte) 0);
        forEachPart(position, position + count, (memory, begin, size) -> memory.read(0, buffer, offset + (int) (begin - position), (int) size));
        return count;
    }

    private void write(byte[] buffer, int offset, int length, long position) {
        if (length == 0) {
            return;
        }
        long end = position + length;
        allocate(position, end);
        if (end > this.length) {
            setLength(end);
        }
        forEachPart(position, end, (memory, begin, size) -> memory.write(0, buffer, offset + (int) (begin - position), (int) size));
    }

    private void map(Backend backend, long address, long size, int perms, long offset) {
        allocate(offset, offset + size);
        forEachPart(offset, offset + size, (memory, begin, length) -> backend.mem_map_ptr(address + begin - offset, length, perms, memory));
    }

    private void close() {
        if (--users == 0) {
            segments.values().forEach(segment -> segment.pages.close());
            segments.clear();
        }
    }

    private static final class Opened extends OpenFile {

        private final MemoryFile file;
        private long position;

        private Opened(MemoryFile file) {
            super(file.name);
            this.file = file;
        }

        @Override
        public boolean isInMemory() {
            return true;
        }

        @Override
        public void map(Backend backend, long address, long size, int perms, long offset) {
            file.map(backend, address, size, perms, offset);
        }

        @Override
        public int read(byte[] buffer, int offset, int length) {
            int read = file.read(buffer, offset, length, position);
            if (read > 0) {
                position += read;
            }
            return read;
        }

        @Override
        public void write(byte[] buffer, int offset, int length) {
            file.write(buffer, offset, length, position);
            position += length;
        }

        @Override
        public long getFilePointer() {
            return position;
        }

        @Override
        public void seek(long position) {
            this.position = position;
        }

        @Override
        public long length() {
            return file.length;
        }

        @Override
        public void setLength(long length) {
            file.setLength(length);
        }

        @Override
        void closeFile() {
            file.close();
        }

    }

}
