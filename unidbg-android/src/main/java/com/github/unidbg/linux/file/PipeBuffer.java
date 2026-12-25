package com.github.unidbg.linux.file;

import com.github.unidbg.file.BaseInode;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.DataQueue;

/**
 * The bytes on their way through a pipe, in pages as Linux has them: how much fits depends on how the writes filled them.
 */
public class PipeBuffer extends DataQueue {

    private static final int PAGE_SIZE = 0x1000;
    private static final int MAX_PAGES = 0x100; // /proc/sys/fs/pipe-max-size

    final long inode = BaseInode.nextAnonymous();

    private int maxPages = 16;
    private boolean writerClosed;
    private boolean readerClosed;

    /**
     * @param limited false to take all of the data
     * @return the number of bytes written, or a negative errno, EAGAIN without any space
     */
    int write(byte[] data, boolean limited) {
        if (data.length == 0) {
            return 0;
        }
        if (readerClosed) {
            return -UnixEmulator.EPIPE;
        }
        int written = 0;
        int rest = data.length % PAGE_SIZE; // which goes to the last page when it has the space for all of it
        Chunk last = chunks.peekLast();
        if (last != null && rest <= last.getSpace()) {
            last.append(data, 0, rest);
            written = rest;
        }
        while (written < data.length && (!limited || hasSpace())) {
            Chunk page = new Chunk(PAGE_SIZE);
            int length = Math.min(data.length - written, PAGE_SIZE);
            page.append(data, written, length);
            chunks.add(page);
            written += length;
        }
        onWritten(written);
        return written == 0 ? -UnixEmulator.EAGAIN : written;
    }

    /**
     * @return whether another page fits
     */
    boolean hasSpace() {
        return chunks.size() < maxPages;
    }

    @Override
    protected void onRemoved(Chunk page) {
        if (chunks.size() == maxPages - 1) {
            onSpace(); // it was full
        }
    }

    int getSize() {
        return maxPages * PAGE_SIZE;
    }

    /**
     * @return the size that it has then, or a negative errno
     */
    int setSize(int size) {
        int pages = 1;
        while (pages < MAX_PAGES && pages * PAGE_SIZE < size) {
            pages *= 2;
        }
        if (size < 0 || size > pages * PAGE_SIZE) {
            return -UnixEmulator.EPERM;
        }
        if (pages < chunks.size()) {
            return -UnixEmulator.EBUSY;
        }
        maxPages = pages;
        return getSize();
    }

    /**
     * @return whether a read has something to give at once, which may be the end
     */
    boolean canRead() {
        return available() > 0 || writerClosed;
    }

    boolean isWriterClosed() {
        return writerClosed;
    }

    boolean isReaderClosed() {
        return readerClosed;
    }

    /**
     * @return how much was written so far, and one more for the end.
     */
    long getTotalInput() {
        return writerClosed ? getTotalWritten() + 1 : getTotalWritten();
    }

    void closeWriter() {
        writerClosed = true;
    }

    void closeReader() {
        readerClosed = true;
    }

}
