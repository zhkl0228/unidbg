package com.github.unidbg.ios.file;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.DataQueue;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * One of the two ends of a pipe.
 */
public final class PipedFileIO extends UnnamedFileIO {

    private static final Logger log = LoggerFactory.getLogger(PipedFileIO.class);

    private static final int SIZE = 0x10000;
    private static final int FIRST_SIZE = 0x4000; // of the buffer, until a write needs more
    private static final int PIPE_BUF = 512; // a write up to this size is never split

    /**
     * @return the end to read from, and the one to write to
     */
    public static DarwinFileIO[] createPipe() {
        DataQueue queue = new DataQueue();
        PipedFileIO reader = new PipedFileIO(IOConstants.O_RDONLY, queue);
        PipedFileIO writer = new PipedFileIO(IOConstants.O_WRONLY, queue);
        reader.other = writer;
        writer.other = reader;
        return new DarwinFileIO[]{reader, writer};
    }

    private final boolean writer;
    private final DataQueue queue;
    private PipedFileIO other;
    private boolean closed;
    private boolean expanded; // for the writer

    private PipedFileIO(int oflags, DataQueue queue) {
        super(oflags);
        this.writer = oflags == IOConstants.O_WRONLY;
        this.queue = queue;
    }

    @Override
    public void close() {
        closed = true;
    }

    @Override
    protected boolean isInputEnded() {
        return other.closed;
    }

    @Override
    protected boolean hasInput() {
        return !writer && queue.available() > 0;
    }

    @Override
    protected boolean isOutputEnded() {
        return other.closed;
    }

    @Override
    protected boolean hasSpace() {
        return writer && SIZE - queue.available() >= PIPE_BUF;
    }

    @Override
    protected int available() {
        return queue.available();
    }

    @Override
    public long getInputSize() {
        return queue.available();
    }

    private int getCapacity() {
        return (writer ? this : other).expanded ? SIZE : FIRST_SIZE;
    }

    @Override
    public boolean hasInput(long lowWaterMark) {
        return queue.available() >= Math.min(lowWaterMark, getCapacity());
    }

    /**
     * Unlike poll this does not count what the buffer gets when it grows.
     */
    @Override
    public boolean hasSpace(long lowWaterMark) {
        return getOutputSpace() >= Math.max(Math.min(lowWaterMark, getCapacity()), PIPE_BUF);
    }

    @Override
    public long getOutputSpace() {
        return other.closed ? 0 : getCapacity() - queue.available();
    }

    @Override
    public int getPendingError() {
        return 0;
    }

    /**
     * A read counts as well: the kqueue tells of what it left.
     */
    @Override
    public long getTotalInput() {
        long totalRead = queue.getTotalWritten() - queue.available();
        return queue.getTotalWritten() + totalRead;
    }

    @Override
    public long getTotalSpace() {
        return getTotalInput();
    }

    @Override
    public boolean canRead() {
        return writer || closed || other.closed || queue.available() > 0;
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        if (writer) {
            return -UnixEmulator.EBADF;
        }
        if (count == 0) {
            return 0;
        }
        checkInput();
        byte[] data = queue.read(count, false);
        buffer.write(0, data, 0, data.length);
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(data, "read " + this));
        }
        return data.length;
    }

    @Override
    public int write(byte[] data, boolean dontWait) {
        if (!writer) {
            return -UnixEmulator.EBADF;
        }
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(data, "write " + this));
        }
        if (closed || other.closed) {
            return -UnixEmulator.EPIPE; // also without any data
        }
        int length = dontWait ? Math.min(data.length, SIZE - queue.available()) : data.length;
        if (length < data.length && (length == 0 || data.length <= PIPE_BUF)) {
            return -UnixEmulator.EAGAIN;
        }
        expanded |= queue.available() + data.length > FIRST_SIZE;
        queue.add(data, 0, length);
        return length;
    }

    @Override
    protected int getMode() {
        return IO.S_IFIFO | 0660;
    }

    @Override
    protected int getBlockSize() {
        return 0x4000;
    }

    @Override
    public String toString() {
        return (writer ? "PipedWrite@" : "PipedRead@") + Integer.toHexString(System.identityHashCode(queue));
    }

}
