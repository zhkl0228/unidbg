package com.github.unidbg.linux.file;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;

/**
 * The data on its way to a reader, in the pieces that the kernel keeps it in.
 */
class DataQueue {

    static final class Chunk {
        private final byte[] data;
        private int start;
        private int end;

        Chunk(int capacity) {
            this.data = new byte[capacity];
        }

        void append(byte[] from, int offset, int length) {
            System.arraycopy(from, offset, data, end, length);
            end += length;
        }

        int length() {
            return end - start;
        }

        int getSpace() {
            return data.length - end;
        }

        int getCapacity() {
            return data.length;
        }
    }

    final Deque<Chunk> chunks = new ArrayDeque<>();
    private int available;
    private long totalWritten;
    private long totalSpace;

    /**
     * Called when all of a chunk was read.
     */
    void onRemoved(Chunk chunk) {
    }

    /**
     * Adds a chunk with the data.
     */
    void add(byte[] data, int offset, int length) {
        Chunk chunk = new Chunk(length);
        chunk.append(data, offset, length);
        chunks.add(chunk);
        onWritten(length);
    }

    final void onWritten(int length) {
        available += length;
        totalWritten += length;
    }

    final void onSpace() {
        totalSpace++;
    }

    final int available() {
        return available;
    }

    /**
     * @return how much was written so far
     */
    final long getTotalWritten() {
        return totalWritten;
    }

    final long getTotalSpace() {
        return totalSpace;
    }

    /**
     * @param peek leaves what it returns to be read again
     * @return as much as there is, up to count bytes
     */
    final byte[] read(int count, boolean peek) {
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

    /**
     * Takes the first chunk out, with what was not read of it.
     */
    final void removeFirst() {
        Chunk chunk = chunks.remove();
        available -= chunk.length();
        onRemoved(chunk);
    }

}
