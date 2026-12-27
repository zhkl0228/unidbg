package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.unix.UnixEmulator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;

/**
 * What memfd_create makes: a file without a name in the file system, which is a temporary one on the host.
 */
public final class MemoryFileIO extends SimpleFileIO {

    private static final Logger log = LoggerFactory.getLogger(MemoryFileIO.class);

    private static final int MFD_CLOEXEC = 1;
    private static final int MFD_ALLOW_SEALING = 2;
    private static final int MFD_NOEXEC_SEAL = 8;
    private static final int MFD_EXEC = 0x10;
    private static final int MAX_NAME_LENGTH = 249;

    private static final int F_SEAL_SEAL = 1; // no more of them
    private static final int F_SEAL_SHRINK = 2;
    private static final int F_SEAL_GROW = 4;
    private static final int F_SEAL_WRITE = 8;
    private static final int F_SEAL_FUTURE_WRITE = 0x10;
    private static final int F_SEAL_EXEC = 0x20;

    /**
     * What all that have the file open share.
     */
    private static final class Content {
        private final File file;
        private final Inode inode;
        private int seals;
        private int users;

        private Content(File file, Inode inode, int seals) {
            this.file = file;
            this.inode = inode;
            this.seals = seals;
        }
    }

    /**
     * @return null for a name or flags that Linux does not take
     */
    public static MemoryFileIO create(String name, int flags) {
        if ((flags & ~(MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL | MFD_EXEC)) != 0 || name.getBytes(StandardCharsets.UTF_8).length > MAX_NAME_LENGTH) {
            return null;
        }
        boolean executable = (flags & MFD_NOEXEC_SEAL) == 0;
        int seals = !executable ? F_SEAL_EXEC : (flags & MFD_ALLOW_SEALING) == 0 ? F_SEAL_SEAL : 0;
        try {
            File file = File.createTempFile("unidbg", ".memfd");
            file.deleteOnExit(); // when the guest does not close it
            Content content = new Content(file, Inode.createNameless(executable ? 0777 : 0666), seals);
            return new MemoryFileIO(IOConstants.O_RDWR, "/memfd:" + name, content);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * @param flags those of memfd_create
     */
    public static int getOpenFlags(int flags) {
        return (flags & MFD_CLOEXEC) == 0 ? IOConstants.O_RDWR : IOConstants.O_RDWR | IOConstants.O_CLOEXEC;
    }

    private final Content content;

    private MemoryFileIO(int oflags, String path, Content content) {
        super(oflags, content.file, path);
        this.content = content;
    }

    private boolean open; // not when it only was looked up

    @Override
    public void onOpen(Emulator<?> emulator) {
        super.onOpen(emulator);

        open = true;
        content.users++;
    }

    /**
     * @return one with a position of its own
     */
    public MemoryFileIO reopen(int oflags) {
        return new MemoryFileIO(oflags, path, content);
    }

    @Override
    public Inode getInode(Emulator<?> emulator) {
        return content.inode;
    }

    @Override
    public void close() {
        super.close();
        if (open && --content.users == 0 && !file.delete()) { // a mapping of it goes on, but on Windows
            log.debug("The host does not delete {}", file);
        }
    }

    private boolean isSealed(int seals) {
        return (content.seals & seals) != 0;
    }

    @Override
    public int fcntl(Emulator<?> emulator, int cmd, long arg) {
        if (cmd == F_GET_SEALS) {
            return content.seals;
        }
        if (cmd != F_ADD_SEALS) {
            return super.fcntl(emulator, cmd, arg);
        }
        if ((arg & ~(F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE | F_SEAL_EXEC)) != 0) {
            return -UnixEmulator.EINVAL;
        }
        if (isSealed(F_SEAL_SEAL) || (oflags & IOConstants.O_ACCMODE) == IOConstants.O_RDONLY) {
            return -UnixEmulator.EPERM;
        }
        if ((arg & F_SEAL_WRITE) != 0 && content.inode.isMappedToWrite()) {
            return -UnixEmulator.EBUSY;
        }
        content.seals |= (int) arg;
        return 0;
    }

    @Override
    public int write(byte[] data) {
        boolean grows = isSealed(F_SEAL_GROW) && lseek(0, SEEK_CUR) + data.length > getFileLength();
        return grows || isSealed(F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) ? -UnixEmulator.EPERM : super.write(data);
    }

    @Override
    public int fallocate(int mode, long offset, long length) {
        return offset + length > getFileLength() && isSealed(F_SEAL_GROW) ? -UnixEmulator.EPERM : super.fallocate(mode, offset, length);
    }

    @Override
    public int checkMapping(boolean write) {
        return write && isSealed(F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) ? -UnixEmulator.EPERM : super.checkMapping(write);
    }

    @Override
    public int ftruncate(long length) {
        long size = getFileLength();
        return length < size && isSealed(F_SEAL_SHRINK) || length > size && isSealed(F_SEAL_GROW) ? -UnixEmulator.EPERM : super.ftruncate(length);
    }

}
