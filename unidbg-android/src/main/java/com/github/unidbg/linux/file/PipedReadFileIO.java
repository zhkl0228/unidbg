package com.github.unidbg.linux.file;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class PipedReadFileIO extends PipedFileIO {

    private static final Logger log = LoggerFactory.getLogger(PipedReadFileIO.class);

    public PipedReadFileIO(PipeBuffer buffer, int writefd) {
        super(IOConstants.O_RDONLY, buffer, writefd);
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        byte[] data = this.buffer.read(count, false);
        buffer.write(0, data, 0, data.length);
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(data, "read fd=" + writefd));
        }
        return data.length;
    }

    @Override
    public int write(byte[] data) {
        return -UnixEmulator.EBADF;
    }

    @Override
    public boolean canRead() {
        return buffer.canRead();
    }

    @Override
    public int getPollEvents() {
        return (buffer.available() > 0 ? POLLIN : 0) | (buffer.isWriterClosed() ? POLLHUP : 0);
    }

    @Override
    public long getTotalInput() {
        return buffer.getTotalInput();
    }

    @Override
    public void close() {
        buffer.closeReader();
    }

    @Override
    public String toString() {
        return "PipedRead: " + writefd;
    }
}
