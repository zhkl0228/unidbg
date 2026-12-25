package com.github.unidbg.file.linux;

import com.github.unidbg.file.BaseInode;

import java.io.File;
import java.nio.file.attribute.FileTime;

/**
 * The mode and the owner that the guest gives a file last as long as the emulator does.
 */
public final class Inode extends BaseInode {

    Inode(long number, File file) {
        super(number, file);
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
