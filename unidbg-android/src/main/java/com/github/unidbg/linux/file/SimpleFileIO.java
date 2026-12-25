package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.Utils;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.file.OpenFile;
import com.github.unidbg.file.linux.BaseAndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.file.linux.StatStructure;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.apache.commons.io.FileUtils;
import org.apache.commons.io.IOUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;

public class SimpleFileIO extends BaseAndroidFileIO implements NewFileIO {

    private static final Logger log = LoggerFactory.getLogger(SimpleFileIO.class);

    protected final File file;
    protected final String path;
    private OpenFile _openFile;

    private synchronized OpenFile checkOpenFile() {
        try {
            if (_openFile == null) {
                FileUtils.forceMkdir(file.getParentFile());
                if (!file.exists() && !file.createNewFile()) {
                    throw new IOException("createNewFile failed: " + file);
                }
                _openFile = OpenFile.open(file, "rws");
                onFileOpened(_openFile);
            }
            return _openFile;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public SimpleFileIO(int oflags, File file, String path) {
        super(oflags);
        this.file = file;
        this.path = path;

        if (file.isDirectory()) {
            throw new IllegalArgumentException("file is directory: " + file);
        }
        if (!file.exists()) {
            throw new IllegalArgumentException("file not exists: " + file);
        }
    }

    /**
     * @return the file on the host
     */
    public final File getHostFile() {
        return file;
    }

    void onFileOpened(OpenFile openFile) throws IOException {
    }

    @Override
    public void close() {
        IOUtils.closeQuietly(_openFile);

        if (debugStream != null) {
            try {
                debugStream.flush();
            } catch (IOException ignored) {
            }
        }
    }

    @SuppressWarnings("resource")
    @Override
    public int write(byte[] data) {
        try {
            if (debugStream != null) {
                debugStream.write(data);
                debugStream.flush();
            }

            if (log.isDebugEnabled() && data.length < 0x3000) {
                Inspector.inspect(data, "write");
            }

            OpenFile openFile = checkOpenFile();
            if ((oflags & IOConstants.O_APPEND) != 0) {
                openFile.seek(openFile.length());
            }
            openFile.write(data, 0, data.length);
            return data.length;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    OutputStream debugStream;

    void setDebugStream(OutputStream stream) {
        this.debugStream = new BufferedOutputStream(stream);
    }

    @Override
    public int read(Backend backend, Pointer pointer, final int _count) {
        OpenFile openFile = checkOpenFile();
        return Utils.readFile(openFile, pointer, _count);
    }

    @Override
    public int pread(Backend backend, Pointer buffer, int count, long offset) {
        try {
            OpenFile openFile = checkOpenFile();
            long position = openFile.getFilePointer();
            openFile.seek(offset);
            int read = Utils.readFile(openFile, buffer, count);
            openFile.seek(position);
            return read;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Not by the name, which the guest may have changed or deleted since it opened the file.
     */
    private long getFileLength() {
        try {
            return _openFile == null ? file.length() : _openFile.length();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        int st_mode;
        if (IO.STDOUT.equals(file.getName())) {
            st_mode = IO.S_IFCHR | 0x777;
        } else if(Files.isSymbolicLink(file.toPath())) {
            st_mode = IO.S_IFLNK;
        } else {
            st_mode = IO.S_IFREG;
        }
        stat.st_dev = 1;
        stat.st_mode = st_mode;
        stat.st_uid = 0;
        stat.st_gid = 0;
        stat.st_size = getFileLength();
        stat.st_blksize = emulator.getPageAlign();
        stat.st_ino = 1;
        stat.st_blocks = ((stat.st_size + emulator.getPageAlign() - 1) / emulator.getPageAlign());
        stat.setLastModification(file.lastModified());
        stat.pack();
        return 0;
    }

    private static final class MmapBuffer extends ByteArrayOutputStream {
        MmapBuffer() {
        }

        MmapBuffer(int capacity) {
            super(capacity);
        }

        void readFrom(OpenFile file, int length) throws IOException {
            byte[] overflow = null;
            while (true) {
                int remaining = length - count;
                if (remaining == 0) {
                    return;
                }
                int available = buf.length - count;
                if (available > 0) {
                    // Limit per-read native scratch while filling the owned result buffer.
                    int read = file.read(buf, count, Math.min(remaining, Math.min(available, 64 * 1024)));
                    if (read == -1) {
                        return;
                    }
                    count += read;
                } else {
                    // Preserve growth when the file changes after its initial length query.
                    if (overflow == null) {
                        overflow = new byte[1024];
                    }
                    int read = file.read(overflow, 0, Math.min(remaining, overflow.length));
                    if (read == -1) {
                        return;
                    }
                    write(overflow, 0, read);
                }
            }
        }

        byte[] finish() {
            // This one-shot buffer is never retained or reused after return.
            return count == buf.length ? buf : toByteArray();
        }
    }

    @Override
    protected byte[] getMmapData(long addr, int offset, int length) throws IOException {
        OpenFile openFile = checkOpenFile();
        openFile.seek(offset);
        int remaining = (int) (openFile.length() - openFile.getFilePointer());
        MmapBuffer baos = remaining <= 0 ? new MmapBuffer() : new MmapBuffer(Math.min(length, remaining));
        baos.readFrom(openFile, length);
        return baos.finish();
    }

    @Override
    public String toString() {
        return path;
    }

    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        if (IO.STDOUT.equals(path) || IO.STDERR.equals(path)) {
            return 0;
        }
        if (request != TCGETS) {
            log.warn("ioctl request=0x{}, argp=0x{} is not for a regular file: {}, LR={}", Long.toHexString(request), Long.toHexString(argp), path, emulator.getContext().getLRPointer());
        }
        return -UnixEmulator.ENOTTY;
    }

    @Override
    public int lseek(int offset, int whence) {
        return (int) seek(offset, whence);
    }

    @SuppressWarnings("resource")
    private long seek(long offset, int whence) {
        try {
            OpenFile openFile = checkOpenFile();
            long position;
            switch (whence) {
                case SEEK_SET:
                    position = offset;
                    break;
                case SEEK_CUR:
                    position = openFile.getFilePointer() + offset;
                    break;
                case SEEK_END:
                    position = openFile.length() + offset;
                    break;
                default:
                    return super.lseek((int) offset, whence);
            }
            if (position < 0) {
                return -UnixEmulator.EINVAL;
            }
            openFile.seek(position);
            return position;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public int llseek(long offset, Pointer result, int whence) {
        long position = seek(offset, whence);
        if (position < 0) {
            return (int) position;
        }
        result.setLong(0, position);
        return 0;
    }

    @SuppressWarnings("resource")
    @Override
    public int ftruncate(int length) {
        try {
            checkOpenFile().setLength(length);
            return 0;
        } catch (IOException e) {
            log.debug("ftruncate failed", e);
            return -1;
        }
    }

    @Override
    public String getPath() {
        return path;
    }
}
