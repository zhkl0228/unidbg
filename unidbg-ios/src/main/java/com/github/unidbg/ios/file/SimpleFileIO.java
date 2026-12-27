package com.github.unidbg.ios.file;

import com.alibaba.fastjson.util.IOUtils;
import com.github.unidbg.Emulator;
import com.github.unidbg.Utils;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.OpenFile;
import com.github.unidbg.file.ios.BaseDarwinFileIO;
import com.github.unidbg.file.ios.DarwinFileSystem;
import com.github.unidbg.file.ios.DarwinInode;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.file.ios.RegularFileIO;
import com.github.unidbg.file.ios.StatStructure;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.OutputStream;

public class SimpleFileIO extends BaseDarwinFileIO implements RegularFileIO {

    private static final Logger log = LoggerFactory.getLogger(SimpleFileIO.class);

    protected final File file;
    protected final String path;
    private OpenFile _openFile;
    private DarwinInode inode;

    private synchronized OpenFile checkOpenFile() {
        try {
            if (_openFile == null) {
                _openFile = OpenFile.open(file, "rws");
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
    public DarwinInode getInode(Emulator<?> emulator) {
        if (inode == null) {
            inode = ((DarwinFileSystem) emulator.getFileSystem()).getInode(file);
        }
        return inode;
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

    @Override
    public int fcntl(Emulator<?> emulator, int cmd, long arg) {
        if (cmd == F_GETPATH) {
            UnidbgPointer pointer = UnidbgPointer.pointer(emulator, arg);
            if (pointer != null) {
                pointer.setString(0, getPath());
            }
            return 0;
        }

        return super.fcntl(emulator, cmd, arg);
    }

    @Override
    public void close() {
        IOUtils.close(_openFile);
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
        return write(data, openFile -> {
            if ((oflags & IOConstants.O_APPEND) != 0) {
                openFile.seek(openFile.length());
            }
            openFile.write(data, 0, data.length);
        });
    }

    /**
     * Unlike Linux Darwin writes at the offset even when the file was opened to append to it.
     */
    @Override
    public int pwrite(byte[] data, long offset) {
        return write(data, openFile -> openFile.write(data, 0, data.length, offset));
    }

    private interface Writer {
        void write(OpenFile openFile) throws IOException;
    }

    private int write(byte[] data, Writer writer) {
        if (!isWritable()) {
            return -UnixEmulator.EBADF;
        }
        try {
            if (debugStream != null) {
                debugStream.write(data);
                debugStream.flush();
            }

            if (log.isDebugEnabled() && data.length < 0x3000) {
                Inspector.inspect(data, "write");
            }

            writer.write(checkOpenFile());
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
        if (!isReadable()) {
            return -UnixEmulator.EBADF;
        }
        OpenFile openFile = checkOpenFile();
        return Utils.readFile(openFile, pointer, _count);
    }

    @SuppressWarnings("resource")
    @Override
    protected byte[] getMmapData(long addr, long offset, int length) throws IOException {
        OpenFile openFile = checkOpenFile();
        long remaining = openFile.length() - offset;
        ByteArrayOutputStream baos = remaining <= 0 ? new ByteArrayOutputStream() : new ByteArrayOutputStream((int) Math.min(length, remaining));
        byte[] buf = new byte[1024];
        do {
            int count = length - baos.size();
            if (count == 0) {
                break;
            }

            if (count > buf.length) {
                count = buf.length;
            }

            int read = openFile.read(buf, 0, count, offset + baos.size());
            if (read == -1) {
                break;
            }

            baos.write(buf, 0, read);
        } while (true);
        return baos.toByteArray();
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

        return super.ioctl(emulator, request, argp);
    }

    @SuppressWarnings("resource")
    @Override
    public long lseek(long offset, int whence) {
        try {
            OpenFile openFile = checkOpenFile();
            long position = getOffset(openFile.getFilePointer(), openFile.length(), offset, whence);
            if (position >= 0) {
                openFile.seek(position);
            }
            return position;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Not by the name, which the guest may have changed or deleted since it opened the file.
     */
    @Override
    public final long getLength() {
        try {
            return _openFile == null ? file.length() : _openFile.length();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    protected vtype getType(Emulator<?> emulator) {
        return getInode(emulator).isSocket() ? vtype.VSOCK : vtype.VREG;
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        getInode(emulator).stat(stat, path, IO.S_IFREG, 1, getLength());
        return 0;
    }

    @SuppressWarnings("resource")
    @Override
    public int ftruncate(long length) {
        if (!isWritable()) {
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
    public String getPath() {
        return path;
    }

}
