package com.github.unidbg.linux.file;

import com.alibaba.fastjson.util.IOUtils;
import com.github.unidbg.Emulator;
import com.github.unidbg.file.StdoutCallback;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.file.linux.StatStructure;
import com.github.unidbg.unix.UnixEmulator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.io.PrintStream;
import java.io.RandomAccessFile;

public class Stdout extends SimpleFileIO {

    private static final Logger log = LoggerFactory.getLogger(Stdout.class);

    private final boolean err;
    private final PrintStream out;
    private final StdoutCallback callback;

    public Stdout(int oflags, File file, String path, boolean err, StdoutCallback callback) {
        super(oflags, file, path);
        this.callback = callback;

        this.err = err;
        out = err ? System.err : System.out;

        if (log.isDebugEnabled()) {
            setDebugStream(err ? System.err : System.out);
        }

        stdio = true;
    }

    @Override
    public void close() {
        super.close();

        IOUtils.close(output);
    }

    private RandomAccessFile output;

    @Override
    public int write(byte[] data) {
        try {
            if (output == null) {
                output = new RandomAccessFile(file, "rw");
                output.getChannel().truncate(0);
            }

            if (debugStream != null) {
                debugStream.write(data);
            }
            boolean enablePrint = true;
            if (callback != null) {
                enablePrint = callback.notifyOut(data, err);
            }
            if (enablePrint && log.isWarnEnabled()) {
                out.write(data);
                out.flush();
            }

            output.write(data);
            return data.length;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * It is a terminal, see ioctl.
     */
    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        return Stdin.fstat(stat);
    }

    @Override
    public Inode getInode(Emulator<?> emulator) {
        return null;
    }

    @Override
    public void onOpen(Emulator<?> emulator) {
    }

    @Override
    public long lseek(long offset, int whence) {
        return -UnixEmulator.ESPIPE;
    }

    @Override
    public int ftruncate(long length) {
        return -UnixEmulator.EINVAL;
    }

    @Override
    public int fallocate(int mode, long offset, long length) {
        return -UnixEmulator.ENODEV;
    }

    @Override
    public String getPath() {
        return Stdin.TERMINAL;
    }
}
