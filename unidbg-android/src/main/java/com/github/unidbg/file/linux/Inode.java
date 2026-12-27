package com.github.unidbg.file.linux;

import com.github.unidbg.file.BaseInode;

import java.io.File;
import java.nio.file.attribute.FileTime;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The mode, the owner and the extended attributes that the guest gives a file last as long as the emulator does.
 */
public final class Inode extends BaseInode {

    /**
     * The extended attributes by their names, in the order in which the guest set them.
     */
    private final Map<String, byte[]> attributes = new LinkedHashMap<>();

    Inode(long number, File file) {
        super(number, file);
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
        Inode inode = new Inode(nextAnonymous(), null);
        inode.setDeleted();
        inode.setMode(mode);
        return inode;
    }

    /**
     * @param type S_IFREG, S_IFDIR or S_IFLNK
     */
    public void stat(StatStructure stat, int type, int links, long size) {
        stat.st_dev = 1;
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
