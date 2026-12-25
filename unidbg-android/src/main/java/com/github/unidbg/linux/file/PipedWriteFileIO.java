package com.github.unidbg.linux.file;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.LimitedFileIO;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class PipedWriteFileIO extends PipedFileIO implements LimitedFileIO {

    private static final Logger log = LoggerFactory.getLogger(PipedWriteFileIO.class);

    public PipedWriteFileIO(PipeBuffer buffer, int writefd) {
        super(IOConstants.O_WRONLY, buffer, writefd);
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        return -UnixEmulator.EBADF;
    }

    @Override
    public int write(byte[] data) {
        return write(data, false);
    }

    @Override
    public int write(byte[] data, boolean dontWait) {
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(data, "write fd=" + writefd));
        }
        return buffer.write(data, dontWait);
    }

    @Override
    public boolean canWrite() {
        return getPollEvents() != 0;
    }

    @Override
    public boolean raisesSignal(int count) {
        return true;
    }

    @Override
    public int getPollEvents() {
        return (buffer.hasSpace() ? POLLOUT : 0) | (buffer.isReaderClosed() ? POLLERR : 0);
    }

    @Override
    public long getTotalInput() {
        return 0;
    }

    @Override
    public long getTotalSpace() {
        return buffer.getTotalSpace();
    }

    @Override
    public void close() {
        buffer.closeWriter();
    }

    @Override
    public String toString() {
        return "PipedWrite: " + writefd;
    }
}
