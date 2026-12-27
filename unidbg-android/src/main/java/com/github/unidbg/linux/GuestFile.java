package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.file.linux.StatStructure;
import com.github.unidbg.linux.file.DirectoryFileIO;
import com.github.unidbg.linux.struct.Stat64;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.attribute.FileTime;
import java.util.Arrays;
import java.util.List;

/**
 * A path of the guest for code in Java, which finds there what native code does: the files of the IO resolvers, those in the
 * root directory and those of the kernel. It fails with the text that java.io has on a phone.
 */
public final class GuestFile {

    public static final int R_OK = 4, W_OK = 2, X_OK = 1;

    private static final int S_IFMT = 0xf000;
    private static final int MODE = 0600; // Java lets nobody else have a new file

    private final AndroidEmulator emulator;
    private final AndroidSyscallHandler handler;
    private final String path;

    /**
     * @param path an absolute one
     */
    public GuestFile(AndroidEmulator emulator, String path) {
        this.emulator = emulator;
        this.handler = (AndroidSyscallHandler) emulator.getSyscallHandler();
        this.path = path;
    }

    /**
     * The guest does not get this one, so it is not written to memory.
     */
    private static final class HostStat extends Stat64 {
        HostStat() {
            super(new Pointer(0));
        }
        @Override
        public void pack() {
        }
    }

    private static Stat64 stat(AndroidEmulator emulator, AndroidFileIO file) {
        Stat64 stat = new HostStat();
        file.fstat(emulator, stat);
        return stat;
    }

    /**
     * @return null when there is no such file
     */
    private Stat64 stat() {
        FileResult<AndroidFileIO> result = handler.lookup(emulator, path);
        return result.isSuccess() ? stat(emulator, result.io) : null;
    }

    private static boolean isType(StatStructure stat, int type) {
        return stat != null && (stat.st_mode & S_IFMT) == type;
    }

    public boolean exists() {
        return handler.lookup(emulator, path).isSuccess();
    }

    public boolean isDirectory() {
        return isType(stat(), IO.S_IFDIR);
    }

    public boolean isFile() {
        return isType(stat(), IO.S_IFREG);
    }

    /**
     * @param mode {@link #R_OK}, {@link #W_OK} and {@link #X_OK}
     */
    public boolean canAccess(int mode) {
        return handler.faccessat(emulator, path, mode) == 0;
    }

    /**
     * @return 0 when there is no such file
     */
    public long length() {
        Stat64 stat = stat();
        return stat == null ? 0 : stat.st_size;
    }

    /**
     * @return milliseconds, which Java had only the seconds of before Android 8, or 0 when there is no such file
     */
    public long lastModified() {
        Stat64 stat = stat();
        if (stat == null) {
            return 0;
        }
        long millis = handler.getSdk() < 26 ? 0 : stat.st_mtim.tv_nsec / 1000000;
        return stat.st_mtim.tv_sec * 1000 + millis;
    }

    /**
     * @return whether there is such a file
     */
    public boolean setLastModified(long millis) {
        FileTime time = FileTime.fromMillis(millis);
        return handler.setTimes(emulator, path, time, time, true) == 0;
    }

    /**
     * @return the names of what is in the directory, null when it is none
     */
    public List<String> list() {
        FileResult<AndroidFileIO> result = handler.lookup(emulator, path);
        return result.isSuccess() && result.io instanceof DirectoryFileIO ? ((DirectoryFileIO) result.io).getNames() : null;
    }

    /**
     * @return 0 or the negative errno
     */
    public int mkdir(int mode) {
        return handler.mkdir(emulator, path, mode);
    }

    /**
     * Deletes a file or an empty directory.
     *
     * @return 0 or the negative errno
     */
    public int delete() {
        int ret = handler.unlink(emulator, path, false);
        return ret == -UnixEmulator.EISDIR ? handler.unlink(emulator, path, true) : ret;
    }

    /**
     * @return 0 or the negative errno
     */
    public int rename(String newPath) {
        return handler.rename(emulator, path, newPath);
    }

    /**
     * Gives the permission bits, or takes them away.
     *
     * @return whether there is such a file
     */
    public boolean setPermission(int bits, boolean set) {
        Stat64 stat = stat();
        if (stat == null) {
            return false;
        }
        int mode = stat.st_mode & 07777;
        return handler.chmod(emulator, path, set ? mode | bits : mode & ~bits) == 0;
    }

    /**
     * @return whether it was not there before
     */
    public boolean create() throws IOException {
        int fd = handler.open(emulator, path, IOConstants.O_RDWR | IOConstants.O_CREAT | IOConstants.O_EXCL, MODE);
        if (fd >= 0) {
            handler.close(emulator, fd);
        } else if (fd != -UnixEmulator.EEXIST) {
            throw new IOException(handler.getSdk() < 24 ? "open failed: " + describe(-fd) : getMessage(-fd));
        }
        return fd >= 0;
    }

    private OpenFile open(int flags) throws FileNotFoundException {
        int fd = handler.open(emulator, path, flags, MODE);
        int errno = Math.max(-fd, 0);
        if (fd >= 0 && isType(stat(emulator, handler.getFileIO(fd)), IO.S_IFDIR)) {
            handler.close(emulator, fd);
            errno = UnixEmulator.EISDIR;
        }
        if (errno != 0) {
            throw new FileNotFoundException(path + ": open failed: " + describe(errno));
        }
        return new OpenFile(emulator, handler, fd);
    }

    /**
     * @return a stream that has a descriptor of the guest, see {@link Descriptor}
     */
    public InputStream openInput() throws FileNotFoundException {
        return new Input(open(IOConstants.O_RDONLY));
    }

    /**
     * Makes the file when it is not there.
     *
     * @return a stream that has a descriptor of the guest, see {@link Descriptor}
     */
    public OutputStream openOutput(boolean append) throws FileNotFoundException {
        return new Output(open(IOConstants.O_WRONLY | IOConstants.O_CREAT | (append ? IOConstants.O_APPEND : IOConstants.O_TRUNC)));
    }

    /**
     * @return as an ErrnoException tells of it, with the text of strerror in parentheses
     */
    private static String describe(int errno) {
        switch (errno) {
            case UnixEmulator.EPERM:
                return "EPERM (Operation not permitted)";
            case UnixEmulator.ENOENT:
                return "ENOENT (No such file or directory)";
            case UnixEmulator.ENXIO:
                return "ENXIO (No such device or address)";
            case UnixEmulator.EBADF:
                return "EBADF (Bad file descriptor)";
            case UnixEmulator.EAGAIN:
                return "EAGAIN (Try again)";
            case UnixEmulator.EACCES:
                return "EACCES (Permission denied)";
            case UnixEmulator.ENOTDIR:
                return "ENOTDIR (Not a directory)";
            case UnixEmulator.EISDIR:
                return "EISDIR (Is a directory)";
            case UnixEmulator.EINVAL:
                return "EINVAL (Invalid argument)";
            case UnixEmulator.EPIPE:
                return "EPIPE (Broken pipe)";
            case UnixEmulator.ELOOP:
                return "ELOOP (Too many symbolic links encountered)";
            default:
                throw new UnsupportedOperationException("errno=" + errno);
        }
    }

    private static String getMessage(int errno) {
        String text = describe(errno);
        return text.substring(text.indexOf('(') + 1, text.length() - 1);
    }

    /**
     * A stream that native code can use the descriptor of.
     */
    public interface Descriptor {
        int getFd();
    }

    /**
     * What a stream has open. Once it is closed another file may have the descriptor.
     */
    private static final class OpenFile {

        private final AndroidEmulator emulator;
        private final AndroidSyscallHandler handler;
        private final int fd;
        private boolean closed;

        OpenFile(AndroidEmulator emulator, AndroidSyscallHandler handler, int fd) {
            this.emulator = emulator;
            this.handler = handler;
            this.fd = fd;
        }

        void checkOpen() throws IOException {
            if (closed) {
                throw new IOException("Stream Closed");
            }
        }

        int read(byte[] data, int offset, int length) throws IOException {
            checkOpen();
            int read = handler.read(emulator, fd, data, offset, length);
            if (read < 0) {
                throw new IOException("read failed: " + describe(-read));
            }
            return read;
        }

        void write(byte[] data) throws IOException {
            checkOpen();
            int written = handler.write(emulator, fd, data);
            if (written < 0) {
                throw new IOException("write failed: " + describe(-written));
            }
        }

        /**
         * @return what is left of a file, 0 when it does not tell its length, as those in /proc
         */
        int available() throws IOException {
            checkOpen();
            AndroidFileIO file = handler.getFileIO(fd);
            return (int) Math.max(0, stat(emulator, file).st_size - file.lseek(0, FileIO.SEEK_CUR));
        }

        void close() {
            if (!closed) {
                closed = true;
                handler.close(emulator, fd);
            }
        }

    }

    private static final class Input extends InputStream implements Descriptor {

        private final OpenFile file;

        Input(OpenFile file) {
            this.file = file;
        }

        @Override
        public int getFd() {
            return file.fd;
        }

        @Override
        public int read() throws IOException {
            byte[] data = new byte[1];
            return read(data, 0, 1) == -1 ? -1 : data[0] & 0xff;
        }

        @Override
        public int read(byte[] data, int offset, int length) throws IOException {
            int read = length == 0 ? 0 : file.read(data, offset, length);
            return read == 0 && length > 0 ? -1 : read;
        }

        @Override
        public int available() throws IOException {
            return file.available();
        }

        @Override
        public void close() {
            file.close();
        }

    }

    private static final class Output extends OutputStream implements Descriptor {

        private final OpenFile file;

        Output(OpenFile file) {
            this.file = file;
        }

        @Override
        public int getFd() {
            return file.fd;
        }

        @Override
        public void write(int b) throws IOException {
            file.write(new byte[]{(byte) b});
        }

        @Override
        public void write(byte[] data, int offset, int length) throws IOException {
            file.write(Arrays.copyOfRange(data, offset, offset + length));
        }

        @Override
        public void close() {
            file.close();
        }

    }

    @Override
    public String toString() {
        return path;
    }

}
