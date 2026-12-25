package com.github.unidbg.linux.file;

import com.github.unidbg.file.linux.Inode;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;

/**
 * The bytes on their way through a pipe, or through a socket pair in one direction. It takes any amount: all threads of
 * the guest share one Java thread, so while a write waited for space nobody could read.
 */
public class PipeBuffer extends InputStream {

    final long inode = Inode.nextAnonymous();

    private final Deque<ByteBuffer> chunks = new ArrayDeque<>();
    private int available;
    private long written;
    private boolean writerClosed;
    private boolean readerClosed;

    private final OutputStream writer = new OutputStream() {
        @Override
        public void write(int b) throws IOException {
            write(new byte[]{(byte) b}, 0, 1);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            if (readerClosed || writerClosed) {
                throw new IOException("Pipe closed");
            }
            if (len > 0) {
                chunks.add(ByteBuffer.wrap(Arrays.copyOfRange(b, off, off + len)));
                available += len;
                written += len;
            }
        }

        @Override
        public void close() {
            writerClosed = true;
        }
    };

    public OutputStream getWriter() {
        return writer;
    }

    /**
     * @return whether a read has something to give at once, which may be the end: the writer is closed, or the reader of
     * a socket pair has shut down its input.
     */
    public boolean canRead() {
        return available > 0 || writerClosed || readerClosed;
    }

    public boolean isWriterClosed() {
        return writerClosed;
    }

    public boolean isReaderClosed() {
        return readerClosed;
    }

    /**
     * @return how much was written so far, and one more for the end.
     */
    public long getTotalInput() {
        return writerClosed ? written + 1 : written;
    }

    @Override
    public int available() {
        return available;
    }

    @Override
    public int read() {
        byte[] b = new byte[1];
        return read(b, 0, 1) == -1 ? -1 : b[0] & 0xff;
    }

    @Override
    public int read(byte[] b, int off, int len) {
        if (!canRead()) {
            throw new IllegalStateException("Nothing to read yet, and only another thread of the guest can write: call setEnableThreadDispatcher(true)");
        }
        if (available == 0) {
            return -1;
        }
        int count = 0;
        while (count < len && available > 0) {
            ByteBuffer chunk = chunks.element();
            int size = Math.min(len - count, chunk.remaining());
            chunk.get(b, off + count, size);
            if (!chunk.hasRemaining()) {
                chunks.remove();
            }
            count += size;
            available -= size;
        }
        return count;
    }

    @Override
    public void close() {
        readerClosed = true;
    }

}
