package com.github.unidbg.linux.file;

import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.DataQueue;

/**
 * The data on its way from one socket of a pair to the other. As on Linux the size of the send buffer limits the memory
 * that the kernel takes for it, which is a lot more than the data when the writes are small.
 */
class SocketBuffer extends DataQueue {

    static final int DEFAULT_SIZE = 212992; // /proc/sys/net/core/wmem_default
    static final int MIN_SIZE = 4608;
    private static final int MAX_CHUNK = 36544; // of a stream
    private static final int PAGE_SIZE = 0x1000;
    private static final int SKB_SIZE = 256;
    private static final int SKB_INFO_SIZE = 320; // it is behind the data
    private static final int MAX_HEAD_STREAM = PAGE_SIZE - SKB_INFO_SIZE;
    private static final int MAX_HEAD_MESSAGE = 4 * PAGE_SIZE - SKB_INFO_SIZE;
    private static final int MAX_FRAGMENTS = 17 * PAGE_SIZE;

    private final boolean messages;

    /**
     * @param messages whether each write is a message of its own, of which a read that is too short loses the rest
     */
    SocketBuffer(boolean messages) {
        this.messages = messages;
    }

    private int size = DEFAULT_SIZE;
    private int used;
    private boolean ended;

    /**
     * @param size SO_SNDBUF, of which Linux takes the double
     */
    void setSize(int size) {
        this.size = toKept(size, MIN_SIZE);
    }

    /**
     * @param size of SO_SNDBUF or SO_RCVBUF, for which there is a limit of the system
     */
    static int toKept(int size, int min) {
        return Math.max(Math.min(size, DEFAULT_SIZE) * 2, min);
    }

    private static int alignPage(int size) {
        return (size + PAGE_SIZE - 1) / PAGE_SIZE * PAGE_SIZE;
    }

    /**
     * @return what the kernel takes for that much data: a sk_buff, a buffer with the first of the data, whose size is a
     * power of two, and pages with the rest of it
     */
    private int getMemorySize(int length) {
        int inPages = Math.max(0, length - (messages ? MAX_HEAD_MESSAGE : MAX_HEAD_STREAM));
        int pages = alignPage(messages ? Math.min(inPages, MAX_FRAGMENTS) : inPages);
        int head = Math.max(0, length - pages) + SKB_INFO_SIZE;
        return SKB_SIZE + Integer.highestOneBit(head - 1) * 2 + pages;
    }

    @Override
    public void add(byte[] data, int offset, int length) {
        super.add(data, offset, length);
        used += getMemorySize(length);
    }

    /**
     * @param limited false to take all of the data
     * @return the number of bytes written, or a negative errno, EAGAIN without any space
     */
    int write(byte[] data, boolean limited) {
        if (ended) {
            return -UnixEmulator.EPIPE;
        }
        if (messages) {
            if (data.length > size - 32) {
                return -UnixEmulator.EMSGSIZE;
            }
            if (limited && used >= size) {
                return -UnixEmulator.EAGAIN;
            }
            add(data, 0, data.length);
            return data.length;
        }
        int written = 0;
        while (written < data.length && (!limited || used < size)) {
            int length = Math.min(data.length - written, Math.min(size / 2 - 64, MAX_CHUNK));
            add(data, written, length);
            written += length;
        }
        return written == 0 && data.length > 0 ? -UnixEmulator.EAGAIN : written;
    }

    /**
     * @return whether poll reports space, which it does once three quarters of the buffer are free
     */
    boolean hasSpace() {
        return used * 4L <= size;
    }

    @Override
    protected void onRemoved(Chunk chunk) {
        used -= getMemorySize(chunk.getCapacity());
        if (hasSpace()) {
            onSpace();
        }
    }

    /**
     * @return whether a read has something to give at once, which may be the end
     */
    boolean canRead() {
        return !chunks.isEmpty() || ended;
    }

    /**
     * Either side was closed or shut down: what was written before can still be read.
     */
    void end() {
        ended = true;
    }

    boolean isEnded() {
        return ended;
    }

    /**
     * @return how much was written so far, and one more for the end.
     */
    long getTotalInput() {
        return ended ? getTotalWritten() + 1 : getTotalWritten();
    }

}
