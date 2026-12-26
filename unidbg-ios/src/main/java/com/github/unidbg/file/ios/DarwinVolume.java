package com.github.unidbg.file.ios;

import com.github.unidbg.ios.struct.kernel.StatFS;

/**
 * The two file systems of a device. Every call that tells of one gives the same number for it.
 */
public enum DarwinVolume {

    SYSTEM("/", "/dev/disk0s1s1", 0x1000002, 0x480d000, 507876, 76016, 70938),
    DATA("/private/var", "/dev/disk0s1s2", 0x1000003, 0x14809080, 3362844, 3000788, 3000788);

    private static final int TYPE_HFS = 0x11;

    private final String mountPoint;
    private final String disk;
    private final int device;
    private final int flags;
    private final long blocks;
    private final long freeBlocks;
    private final long availableBlocks;

    DarwinVolume(String mountPoint, String disk, int device, int flags, long blocks, long freeBlocks, long availableBlocks) {
        this.mountPoint = mountPoint;
        this.disk = disk;
        this.device = device;
        this.flags = flags;
        this.blocks = blocks;
        this.freeBlocks = freeBlocks;
        this.availableBlocks = availableBlocks;
    }

    /**
     * @param path one in which /var and /tmp may stand for the directories in /private that they are links to
     */
    public static DarwinVolume of(String path) {
        String resolved = path.startsWith("/private/") ? path.substring("/private".length()) : path;
        return (resolved + '/').startsWith("/var/") || (resolved + '/').startsWith("/tmp/") ? DATA : SYSTEM;
    }

    /**
     * What stat has for st_dev.
     */
    public int getDevice() {
        return device;
    }

    /**
     * The two parts of a fsid_t.
     */
    public int[] getId() {
        return new int[]{device, TYPE_HFS};
    }

    public void stat(StatFS statFS) {
        statFS.f_bsize = 0x1000;
        statFS.f_iosize = 0x100000;
        statFS.f_blocks = blocks;
        statFS.f_bfree = freeBlocks;
        statFS.f_bavail = availableBlocks;
        statFS.f_files = blocks - 2;
        statFS.f_ffree = availableBlocks;
        statFS.f_fsid = (long) TYPE_HFS << 32 | device;
        statFS.f_owner = 0;
        statFS.f_type = TYPE_HFS;
        statFS.f_flags = flags;
        statFS.f_fssubtype = 0x3;
        statFS.setFsTypeName("hfs");
        statFS.setMntOnName(mountPoint);
        statFS.setMntFromName(disk);
        statFS.pack();
    }

}
