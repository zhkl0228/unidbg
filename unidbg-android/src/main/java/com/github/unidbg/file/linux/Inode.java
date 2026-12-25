package com.github.unidbg.file.linux;

import com.github.unidbg.unix.IO;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicLong;

/**
 * What Linux knows of a file besides its content: the host does not have the mode and the owner that the guest gives it,
 * so they last as long as the emulator does. A file keeps it when it gets another name, and as long as it is open when it
 * is deleted.
 */
public final class Inode {

    private static final int BLOCK_SIZE = 0x1000;

    private static final AtomicLong ANONYMOUS = new AtomicLong(20000);

    /**
     * @return a number for what has no name in the file system, like a pipe or a socket
     */
    public static long nextAnonymous() {
        return ANONYMOUS.incrementAndGet();
    }

    private final long number;

    /**
     * On the host, null when it is in memory only or deleted.
     */
    private File file;
    private boolean deleted;

    /**
     * The guest made the file with the open that is under way.
     */
    private boolean created;

    /**
     * The permission bits, null as long as the guest did not set them.
     */
    private Integer mode;
    private int uid, gid;

    private FileTime accessTime; // null for that of the last modification
    private FileTime modifyTime; // what the guest set, or that of a file that is not on the host
    private FileTime hostModifyTime; // what the host made of modifyTime, which can be less precise
    private FileTime changeTime; // null for that of the last modification

    Inode(long number, File file) {
        this.number = number;
        this.file = file;
        if (file == null) {
            modifyTime = now();
        }
    }

    private static FileTime now() {
        return FileTime.from(Instant.now());
    }

    public long getNumber() {
        return number;
    }

    void setFile(File file) {
        this.file = file;
        changeTime = now();
    }

    void setDeleted() {
        modifyTime = getModifyTime();
        file = null;
        deleted = true;
        changeTime = now();
    }

    void setCreated() {
        created = true;
    }

    /**
     * Sets the permission bits when the guest just made the file.
     */
    public void create(int mode) {
        if (created) {
            created = false;
            this.mode = mode;
        }
    }

    /**
     * @param mode the permission bits, with S_ISUID, S_ISGID and S_ISVTX
     */
    public void setMode(int mode) {
        this.mode = mode;
        changeTime = now();
    }

    /**
     * @return whether the guest took the permission to execute it from everybody, which holds for root as well. Of a file
     * that the guest did not make the mode on a device is not known.
     */
    public boolean isNotExecutable() {
        return mode != null && (mode & 0111) == 0;
    }

    /**
     * @param uid -1 to keep it
     * @param gid -1 to keep it
     */
    public void setOwner(int uid, int gid) {
        if (uid != -1) {
            this.uid = uid;
        }
        if (gid != -1) {
            this.gid = gid;
        }
        changeTime = now();
    }

    /**
     * @return for a symbolic link its own, as what it leads to has another inode, or does not exist
     */
    private FileTime getHostModifyTime() throws IOException {
        return Files.getLastModifiedTime(file.toPath(), LinkOption.NOFOLLOW_LINKS);
    }

    private FileTime getModifyTime() {
        if (file == null) {
            return modifyTime;
        }
        try {
            FileTime time = getHostModifyTime();
            return time.equals(hostModifyTime) ? modifyTime : time;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * @param accessTime null to keep it
     * @param modifyTime null to keep it
     */
    public void setTimes(FileTime accessTime, FileTime modifyTime) {
        this.accessTime = accessTime == null && this.accessTime == null ? getModifyTime() : accessTime == null ? this.accessTime : accessTime;
        if (modifyTime != null) {
            this.modifyTime = modifyTime;
            if (file != null) {
                try {
                    Files.setLastModifiedTime(file.toPath(), modifyTime);
                    hostModifyTime = getHostModifyTime();
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            }
        }
        changeTime = now();
    }

    /**
     * @param type S_IFREG, S_IFDIR or S_IFLNK
     */
    public void stat(StatStructure stat, int type, int links, long size) {
        stat.st_dev = 1;
        stat.setSt_ino(number);
        stat.st_mode = type | (mode == null ? getDefaultMode(type) : mode);
        stat.st_nlink = deleted ? 0 : links;
        stat.st_uid = uid;
        stat.st_gid = gid;
        stat.st_rdev = 0;
        stat.st_size = size;
        stat.st_blksize = BLOCK_SIZE;
        stat.st_blocks = (size + BLOCK_SIZE - 1) / BLOCK_SIZE * (BLOCK_SIZE / 512);

        FileTime modifyTime = getModifyTime();
        FileTime accessTime = this.accessTime == null ? modifyTime : this.accessTime;
        FileTime changeTime = this.changeTime == null || this.changeTime.compareTo(modifyTime) < 0 ? modifyTime : this.changeTime;
        stat.setSt_atim(accessTime.toMillis(), getNanos(accessTime));
        stat.setSt_mtim(modifyTime.toMillis(), getNanos(modifyTime));
        stat.setSt_ctim(changeTime.toMillis(), getNanos(changeTime));
        stat.pack();
    }

    private static int getDefaultMode(int type) {
        switch (type) {
            case IO.S_IFREG:
                return 0644;
            case IO.S_IFDIR:
                return 0755;
            case IO.S_IFLNK:
                return 0777;
            default:
                throw new IllegalArgumentException("type=0x" + Integer.toHexString(type));
        }
    }

    private static long getNanos(FileTime time) {
        return time.toInstant().getNano() % 1000000; // the milliseconds are given apart
    }

}
