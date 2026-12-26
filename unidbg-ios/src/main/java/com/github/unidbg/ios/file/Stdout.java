package com.github.unidbg.ios.file;

import com.alibaba.fastjson.util.IOUtils;
import com.github.unidbg.file.OpenFile;
import com.github.unidbg.file.StdoutCallback;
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

    @Override
    public long lseek(long offset, int whence) {
        try {
            OpenFile openFile = getOutput();
            long position = getOffset(openFile.getFilePointer(), openFile.length(), offset, whence);
            if (position >= 0) {
                openFile.seek(position);
            }
            return position;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public int ftruncate(long length) {
        try {
            getOutput().setLength(length);
            return 0;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
