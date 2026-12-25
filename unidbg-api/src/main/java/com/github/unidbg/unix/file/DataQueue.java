package com.github.unidbg.unix.file;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;

/**
 * The data on its way to a reader, in the pieces that the kernel keeps it in.
 */
public class DataQueue {

    public static final class Chunk {
        private final byte[] data;
        private int start;
        private int end;

        public Chunk(int capacity) {
            this.data = new byte[capacity];
        }

        public void append(byte[] from, int offset, int length) {
            System.arraycopy(from, offset, data, end, length);
            end += length;
        }

        public int length() {
            return end - start;
        }

        public int getSpace() {
            return data.length - end;
        }

        public int getCapacity() {
            return data.length;
        }
    }

    protected final Deque<Chunk> chunks = new ArrayDeque<>();
    private int available;
    private long totalWritten;
    private long totalSpace;

    /**
     * Called when all of a chunk was read.
     */
    protected void onRemoved(Chunk chunk) {
    }

    /**
     * Adds a chunk with the data.
     */
    public void add(byte[] data, int offset, int length) {
        Chunk chunk = new Chunk(length);
        chunk.append(data, offset, length);
        chunks.add(chunk);
        onWritten(length);
    }

    protected final void onWritten(int length) {
        available += length;
        totalWritten += length;
    }

    protected final void onSpace() {
        totalSpace++;
    }

    public final int available() {
        return available;
    }

    /**
     * @return how much was written so far
     */
    public final long getTotalWritten() {
        return totalWritten;
    }

    public final long getTotalSpace() {
        return totalSpace;
    }

    /**
     * @param peek leaves what it returns to be read again
     * @return as much as there is, up to count bytes
     */
    public final byte[] read(int count, boolean peek) {
        byte[] data = new byte[Math.min(count, available)];
        int size = 0;
        Iterator<Chunk> iterator = chunks.iterator();
        while (size < data.length) {
            Chunk chunk = iterator.next();
            int length = Math.min(data.length - size, chunk.length());
            System.arraycopy(chunk.data, chunk.start, data, size, length);
            size += length;
            if (!peek) {
                chunk.start += length;
                available -= length;
                if (chunk.length() == 0) {
                    iterator.remove();
                    onRemoved(chunk);
                }
            }
        }
        return data;
    }

    public final int count() {
        return chunks.size();
    }

    /**
     * @return the size of the first chunk, which is the next message where each is one, or -1 without any
     */
    public final int getFirstSize() {
        return chunks.isEmpty() ? -1 : chunks.element().length();
    }

    /**
     * Drops what was not read.
     */
    public final void clear() {
        while (!chunks.isEmpty()) {
            removeFirst();
        }
    }

    /**
     * Takes the first chunk out, with what was not read of it.
     */
    public final void removeFirst() {
        Chunk chunk = chunks.remove();
        available -= chunk.length();
        onRemoved(chunk);
    }

}
