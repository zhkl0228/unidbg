package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.MemoryFile;
import com.github.unidbg.file.OpenFile;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.unix.UnixEmulator;

import java.nio.charset.StandardCharsets;

/**
 * What memfd_create makes: a file without a name in the file system, which is only in memory.
 */
public final class MemoryFileIO extends SimpleFileIO {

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
        private final MemoryFile file;
        private final Inode inode;
        private int seals;

        private Content(MemoryFile file, Inode inode, int seals) {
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
        String path = "/memfd:" + name;
        return new MemoryFileIO(IOConstants.O_RDWR, path, new Content(new MemoryFile(path), Inode.createNameless(executable ? 0777 : 0666), seals));
    }

    /**
     * @param flags those of memfd_create
     */
    public static int getOpenFlags(int flags) {
        return (flags & MFD_CLOEXEC) == 0 ? IOConstants.O_RDWR : IOConstants.O_RDWR | IOConstants.O_CLOEXEC;
    }

    private final Content content;

    private MemoryFileIO(int oflags, String path, Content content) {
        super(oflags, path);
        this.content = content;
    }

    @Override
    OpenFile openFile(String mode) {
        return content.file.open();
    }

    @Override
    protected long getFileLength() {
        return content.file.getLength();
    }

    @Override
    public boolean isInMemory() {
        return true;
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
