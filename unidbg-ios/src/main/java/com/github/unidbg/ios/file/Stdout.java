package com.github.unidbg.ios.file;

import com.alibaba.fastjson.util.IOUtils;
import com.github.unidbg.Emulator;
import com.github.unidbg.file.OpenFile;
import com.github.unidbg.file.StdoutCallback;
import com.github.unidbg.file.ios.StatStructure;
import com.github.unidbg.unix.UnixEmulator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.io.PrintStream;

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

    private OpenFile output;

    /**
     * Forgets what the last run left in the file.
     */
    private OpenFile getOutput() throws IOException {
        if (output == null) {
            output = OpenFile.open(file, "rw");
            output.setLength(0);
        }
        return output;
    }

    @Override
    public int write(byte[] data) {
        try {
            OpenFile openFile = getOutput();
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

            openFile.write(data, 0, data.length);
            return data.length;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * It is a terminal, see ioctl: the guest prints every line at once then.
     */
    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        return statDevice(emulator, stat, Stdin.TERMINAL);
    }

    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        return Stdin.controlTerminal(emulator, request, argp);
    }

    @Override
    public long lseek(long offset, int whence) {
        return -UnixEmulator.ESPIPE;
    }

    @Override
    public int ftruncate(long length) {
        return 0; // and nothing changes
    }

}
