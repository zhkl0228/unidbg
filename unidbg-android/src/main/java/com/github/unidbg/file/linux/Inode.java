package com.github.unidbg.file.linux;

import com.github.unidbg.file.BaseInode;
import com.github.unidbg.linux.file.DirectoryFileIO.DirentType;
import com.github.unidbg.linux.file.LocalSocket;
import com.github.unidbg.linux.file.PipeBuffer;
import com.github.unidbg.linux.syscall.Credentials;
import com.github.unidbg.unix.IO;

import java.io.File;
import java.nio.file.attribute.FileTime;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The mode, the owner and the extended attributes that the guest gives a file last as long as the emulator does.
 */
public final class Inode extends BaseInode {

    private static final long DISK = 0xb319; // a partition of the flash, mmcblk0p25
    private static final long MEMORY = 1; // the file system of memfd_create, of no disk

    private final long device;

    /**
     * The extended attributes by their names, in the order in which the guest set them.
     */
    private final Map<String, byte[]> attributes = new LinkedHashMap<>();

    /**
     * @param owner the user and the group that it belongs to at first
     */
    Inode(long number, File file, int owner) {
        this(number, file, DISK);
        restore(null, owner, owner);
    }

    private Inode(long number, File file, long device) {
        super(number, file);
        this.device = device;
    }

    /**
     * @return the number of what the file is on, with the major number above the lowest 8 bits
     */
    public long getDevice() {
        return device;
    }

    private int type; // S_IFSOCK or S_IFIFO, 0 for any other file
    private LocalSocket socket; // null once it is closed

    /**
     * Gives the file that was just made to a socket, for others to find it by.
     *
     * @param socket null for one that nobody listens at
     */
    public void makeSocket(LocalSocket socket) {
        this.socket = socket;
        type = IO.S_IFSOCK;
    }

    /**
     * @return also when the socket is closed
     */
    public boolean isSocket() {
        return type == IO.S_IFSOCK;
    }

    /**
     * @return null when it is closed, and for any other file
     */
    public LocalSocket getSocket() {
        return socket;
    }

    public void onSocketClosed() {
        socket = null;
    }

    private PipeBuffer pipe;

    /**
     * Makes a pipe with a name of the file that was just made.
     */
    public void makePipe() {
        pipe = new PipeBuffer();
        type = IO.S_IFIFO;
    }

    /**
     * @return null for any other file
     */
    public PipeBuffer getPipe() {
        return pipe;
    }

    public DirentType getDirentType() {
        return type == IO.S_IFSOCK ? DirentType.DT_SOCK : type == IO.S_IFIFO ? DirentType.DT_FIFO : DirentType.DT_REG;
    }

    private File lastFile; // the name on the host that went last

    void setLastFile(File file) {
        lastFile = file;
    }

    /**
     * @return where the file is on the host, or was as long as it had a name, null when it is in memory only
     */
    File getPlace() {
        File file = getFile();
        return file == null ? lastFile : file;
    }

    public Map<String, byte[]> getAttributes() {
        return attributes;
    }

    /**
     * @param value null to remove it
     */
    public void setAttribute(String name, byte[] value) {
        if (value == null) {
            attributes.remove(name);
        } else {
            attributes.put(name, value);
        }
        setChanged();
    }

    /**
     * @param mode the permission bits
     * @return that of a file in memory, which has no name in the file system
     */
    public static Inode createNameless(int mode) {
        Inode inode = new Inode(nextAnonymous(), null, MEMORY);
        inode.setDeleted();
        inode.setMode(mode);
        return inode;
    }

    /**
     * @return whether the process may do what chown is to do
     */
    public boolean canChangeOwner(Credentials credentials, int newUid, int newGid) {
        return credentials.canChangeOwner(getUid(), getGid(), newUid, newGid);
    }

    /**
     * @param hostType S_IFREG, S_IFIFO, S_IFDIR or S_IFLNK
     */
    public void stat(StatStructure stat, int hostType, int links, long size) {
        int type = isSocket() ? IO.S_IFSOCK : hostType;
        stat.st_dev = device;
        stat.setSt_ino(getNumber());
        stat.st_mode = getMode(type, 0777);
        stat.st_nlink = isDeleted() ? 0 : links;
        stat.st_uid = getUid();
        stat.st_gid = getGid();
        stat.st_rdev = 0;
        stat.st_size = size;
        stat.st_blksize = BLOCK_SIZE;
        stat.st_blocks = getBlocks(size);

        FileTime accessTime = getAccessTime(), modifyTime = getModifyTime(), changeTime = getChangeTime();
        stat.setSt_atim(accessTime.toMillis(), getNanos(accessTime));
        stat.setSt_mtim(modifyTime.toMillis(), getNanos(modifyTime));
        stat.setSt_ctim(changeTime.toMillis(), getNanos(changeTime));
        stat.pack();
    }

    private static long getNanos(FileTime time) {
        return time.toInstant().getNano() % 1000000; // the milliseconds are given apart
    }

}
