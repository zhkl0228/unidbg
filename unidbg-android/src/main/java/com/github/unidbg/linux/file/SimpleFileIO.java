package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.Utils;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.OpenFile;
import com.github.unidbg.file.linux.BaseAndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.file.linux.LinuxFileSystem;
import com.github.unidbg.file.linux.StatStructure;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.SharedFile;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.apache.commons.io.IOUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;

public class SimpleFileIO extends BaseAndroidFileIO implements SharedFile {

    private static final Logger log = LoggerFactory.getLogger(SimpleFileIO.class);

    protected final File file;
    protected final String path;
    private OpenFile _openFile;

    private Inode inode;

    private synchronized OpenFile checkOpenFile() {
        try {
            if (_openFile == null) {
                _openFile = openFile(isWritable() ? "rws" : "r");
                if (isWritable() && (oflags & IOConstants.O_TRUNC) != 0) {
                    _openFile.setLength(0);
                }
            }
            return _openFile;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * @param mode as {@link OpenFile#open(File, String)} has it
     */
    OpenFile openFile(String mode) throws IOException {
        return OpenFile.open(file, mode);
    }

    private boolean isWritable() {
        return (oflags & IOConstants.O_ACCMODE) != IOConstants.O_RDONLY;
    }

    /**
     * Opens the file on the host at once, as the guest may delete it or give its name to another one before it reads.
     */
    @SuppressWarnings("resource")
    @Override
    public void onOpen(Emulator<?> emulator) {
        if (_openFile == null) {
            inode = null; // of the last time when the resolver gives the same object again
        }
        getInode(emulator);
        checkOpenFile();
    }

    @Override
    public Inode getInode(Emulator<?> emulator) {
        if (inode == null) {
            inode = ((LinuxFileSystem) emulator.getFileSystem()).getInode(file, path);
        }
        return inode;
    }

    @SuppressWarnings("resource")
    @Override
    public final OpenFile shareOpenFile() {
        return checkOpenFile().share();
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
     * For a file that is not on the host.
     */
    SimpleFileIO(int oflags, String path) {
        super(oflags);
        this.file = null;
        this.path = path;
    }

    /**
     * @return the file on the host, null for one that is only in memory
     */
    public final File getHostFile() {
        return file;
    }

    @Override
    public void close() {
        IOUtils.closeQuietly(_openFile);
        _openFile = null;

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
            if (!isWritable()) {
                return -UnixEmulator.EBADF;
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
        if ((oflags & IOConstants.O_ACCMODE) == IOConstants.O_WRONLY) {
            return -UnixEmulator.EBADF;
        }
        OpenFile openFile = checkOpenFile();
        return Utils.readFile(openFile, pointer, _count);
    }

    @Override
    public int pread(Backend backend, Pointer buffer, int count, long offset) {
        if ((oflags & IOConstants.O_ACCMODE) == IOConstants.O_WRONLY) {
            return -UnixEmulator.EBADF;
        }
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
    protected long getFileLength() {
        try {
            return _openFile == null ? file.length() : _openFile.length();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        Inode inode = getInode(emulator);
        inode.stat(stat, IO.S_IFREG, inode.getLinks(), getFileLength());
        return 0;
    }

    @Override
    protected byte[] getMmapData(long addr, long offset, int length) throws IOException {
        return checkOpenFile().read(offset, length);
    }

    @Override
    protected int getMmapPartSize() {
        return 0x40000;
    }

    @Override
    public String toString() {
        return path;
    }

    @SuppressWarnings("resource")
    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        if (IO.STDOUT.equals(path) || IO.STDERR.equals(path)) {
            return 0;
        }
        if (request == FIONREAD) {
            OpenFile openFile = checkOpenFile();
            try {
                return setAvailable(emulator, argp, openFile.length() - openFile.getFilePointer());
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
        if (request != TCGETS) {
            log.warn("ioctl request=0x{}, argp=0x{} is not for a regular file: {}, LR={}", Long.toHexString(request), Long.toHexString(argp), path, emulator.getContext().getLRPointer());
        }
        return -UnixEmulator.ENOTTY;
    }

    @SuppressWarnings("resource")
    @Override
    public long lseek(long offset, int whence) {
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
                    return super.lseek(offset, whence);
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

    @SuppressWarnings("resource")
    @Override
    public int ftruncate(long length) {
        if (!isWritable() || length < 0) {
            return -UnixEmulator.EINVAL;
        }
        try {
            checkOpenFile().setLength(length);
            return 0;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public int checkMapping(boolean write) {
        return (oflags & IOConstants.O_ACCMODE) == IOConstants.O_WRONLY || write && !isWritable() ? -UnixEmulator.EACCES : 0;
    }

    private static final int FALLOC_FL_KEEP_SIZE = 1;

    @SuppressWarnings("resource")
    @Override
    public int fallocate(int mode, long offset, long length) {
        if (!isWritable()) {
            return -UnixEmulator.EBADF;
        }
        if (mode == FALLOC_FL_KEEP_SIZE) {
            return 0;
        }
        if (mode != 0) {
            log.warn("fallocate mode=0x{}, offset={}, length={} is not supported: {}", Integer.toHexString(mode), offset, length, path);
            return -UnixEmulator.EOPNOTSUPP;
        }
        try {
            OpenFile openFile = checkOpenFile();
            openFile.setLength(Math.max(openFile.length(), offset + length));
            return 0;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public String getPath() {
        return path;
    }
}
