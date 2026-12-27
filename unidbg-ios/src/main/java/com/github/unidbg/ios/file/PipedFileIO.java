package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * An end of a pipe, or both for one with a name that is open with O_RDWR.
 */
public class PipedFileIO extends StreamFileIO {

    private static final Logger log = LoggerFactory.getLogger(PipedFileIO.class);

    private static final int PIPE_BUF = 512; // a write up to this size is never split

    /**
     * @return the end to read from, and the one to write to
     */
    public static DarwinFileIO[] createPipe(Emulator<?> emulator) {
        PipeBuffer buffer = PipeBuffer.create();
        PipedFileIO reader = new PipedFileIO(IOConstants.O_RDONLY, buffer);
        PipedFileIO writer = new PipedFileIO(IOConstants.O_WRONLY, buffer);
        reader.onOpen(emulator);
        writer.onOpen(emulator);
        return new DarwinFileIO[]{reader, writer};
    }

    final PipeBuffer buffer;
    final boolean reads;
    final boolean writes;
    private boolean closed;

    PipedFileIO(int oflags, PipeBuffer buffer) {
        super(oflags);
        this.buffer = buffer;
        this.reads = isReadable();
        this.writes = isWritable();
    }

    @Override
    public void onOpen(Emulator<?> emulator) {
        buffer.open(reads, writes);
    }

    @Override
    public void close() {
        closed = true;
        buffer.close(reads, writes);
        if (!buffer.hasReader() && !buffer.hasWriter()) {
            buffer.reset();
        }
    }

    @Override
    protected boolean isInputEnded() {
        return reads ? !buffer.hasWriter() : !buffer.hasReader();
    }

    @Override
    protected boolean hasInput() {
        return reads && buffer.available() > 0;
    }

    @Override
    protected boolean isOutputEnded() {
        return writes ? !buffer.hasReader() : !buffer.hasWriter();
    }

    @Override
    protected boolean hasSpace() {
        return writes && buffer.getSpace() >= PIPE_BUF;
    }

    @Override
    protected int available() {
        return buffer.available();
    }

    @Override
    public long getInputSize() {
        return buffer.available();
    }

    @Override
    public boolean hasInput(long lowWaterMark) {
        return buffer.available() >= Math.min(lowWaterMark, buffer.getCapacity());
    }

    /**
     * Unlike poll this does not count what the buffer gets when it grows.
     */
    @Override
    public boolean hasSpace(long lowWaterMark) {
        return getOutputSpace() >= Math.max(Math.min(lowWaterMark, buffer.getCapacity()), PIPE_BUF);
    }

    @Override
    public long getOutputSpace() {
        return isOutputEnded() ? 0 : buffer.getCapacity() - buffer.available();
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
        long totalRead = buffer.getTotalWritten() - buffer.available();
        return buffer.getTotalWritten() + totalRead;
    }

    @Override
    public long getTotalSpace() {
        return getTotalInput();
    }

    @Override
    public boolean canRead() {
        return !reads || closed || !buffer.hasWriter() || buffer.available() > 0;
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        if (!reads) {
            return -UnixEmulator.EBADF;
        }
        if (count == 0) {
            return 0;
        }
        checkInput();
        byte[] data = this.buffer.read(count, false);
        buffer.write(0, data, 0, data.length);
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(data, "read " + this));
        }
        return data.length;
    }

    @Override
    public int write(byte[] data, boolean dontWait) {
        if (!writes) {
            return -UnixEmulator.EBADF;
        }
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(data, "write " + this));
        }
        if (closed || !buffer.hasReader()) {
            return -UnixEmulator.EPIPE; // also without any data
        }
        int length = dontWait ? Math.min(data.length, buffer.getSpace()) : data.length;
        if (length < data.length && (length == 0 || data.length <= PIPE_BUF)) {
            return -UnixEmulator.EAGAIN;
        }
        buffer.write(data, length);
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
        return (writes ? "PipedWrite@" : "PipedRead@") + Integer.toHexString(System.identityHashCode(buffer));
    }

}
