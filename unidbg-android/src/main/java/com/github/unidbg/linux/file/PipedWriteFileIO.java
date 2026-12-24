package com.github.unidbg.linux.file;

import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.BaseAndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.utils.Inspector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;

public class PipedWriteFileIO extends BaseAndroidFileIO implements AndroidFileIO {

    private static final Logger log = LoggerFactory.getLogger(PipedWriteFileIO.class);

    private final int writefd;
    private final PipeBuffer buffer;

    public PipedWriteFileIO(PipeBuffer buffer, int writefd) {
        super(IOConstants.O_WRONLY);

        this.buffer = buffer;
        this.writefd = writefd;
    }

    @Override
    public int lseek(int offset, int whence) {
        return -UnixEmulator.ESPIPE;
    }

    @Override
    public int write(byte[] data) {
        try {
            if (log.isDebugEnabled()) {
                log.debug(Inspector.inspectString(data, "write fd=" + writefd));
            }
            buffer.getWriter().write(data);
            return data.length;
        } catch (IOException e) {
            log.debug("write failed", e);
            return -UnixEmulator.EPIPE;
        }
    }

    @Override
    public int getPollEvents() {
        return buffer.isReaderClosed() ? POLLOUT | POLLERR : POLLOUT;
    }

    @Override
    public long getTotalInput() {
        return 0;
    }

    @Override
    public void close() {
        try {
            buffer.getWriter().close();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public String toString() {
        return "PipedWrite: " + writefd;
    }
}
