package com.github.unidbg.file.ios;

import java.util.Arrays;
import java.util.List;

/**
 * What stat has, for a call that gives some of it in another form: it does not get into the memory of the guest. The times
 * are those of the inode.
 */
final class FileStatus extends StatStructure {

    private static final int SIZE = 0x100; // enough for the fields

    FileStatus() {
        super(new byte[SIZE]);
    }

    @Override
    public void pack() {
    }

    @Override
    public void setSt_atimespec(long tv_sec, long tv_nsec) {
    }

    @Override
    public void setSt_mtimespec(long tv_sec, long tv_nsec) {
    }

    @Override
    public void setSt_ctimespec(long tv_sec, long tv_nsec) {
    }

    @Override
    public void setSt_birthtimespec(long tv_sec, long tv_nsec) {
    }

    @Override
    protected List<String> getFieldOrder() {
        return Arrays.asList("st_dev", "st_mode", "st_nlink", "st_ino", "st_uid", "st_gid", "st_rdev", "st_size", "st_blocks", "st_blksize", "st_flags", "st_gen");
    }

}
