package com.github.unidbg.file.ios;

import com.github.unidbg.ios.struct.kernel.StatFS;

import java.util.UUID;

/**
 * The file systems of a device, in the order that they are mounted. Every call that tells of one gives the same number for it.
 */
public enum DarwinVolume {

    SYSTEM(Format.HFS, "Sochi11D257.N53OS", "965a9045-8957-3bac-8132-2c22d653760d", "/", "/dev/disk0s1s1", 0x1000002, 0x480d000, 507876, 76016, 70938, 42398, 19618, 0x47de),
    DEVICES(Format.DEVFS, null, null, "/dev", "devfs", 0x931f7e08, 0x4101000, 101, 0, 0, 176, 0, 0x2),
    DATA(Format.HFS, "Data", "b3047307-3bb3-3bc1-b3c0-b0cb6546cab7", "/private/var", "/dev/disk0s1s2", 0x1000003, 0x14809080, 3362844, 3000788, 3000788, 15776, 2868, 0x47ce);

    private enum Format {

        HFS("hfs", 0x11, 0x3, 16, 0x482b, 0x1000, 0x100000, 0x16f9f, 0x17fff, 0x57ff,
                new int[]{0x9fe7efff, 0x4007ffff, 0x7, 0x363f, 0}, new int[]{0x9fe7efff, 0x4007ffff, 0x7, 0x363f, 0}),
        DEVFS("devfs", 0x13, 0, 18, 0x4244, 0x200, 0x200, 0x2f26, 0xffff, 0x7fff,
                new int[]{0x8627ddbf, 0x4003d9ff, 0x5, 0x362f, 0}, new int[]{0x02279cbf, 0x4002d93d, 0x4, 0x22b, 0});

        private final String name;
        private final int type;
        private final int subtype;
        private final int tag; // of a vnode
        private final int signature;
        private final int blockSize;
        private final int ioBlockSize;

        // Of a vol_capabilities_attr_t: what the format can, and which bits of that and of the interfaces are valid.
        private final int capabilities;
        private final int validCapabilities;
        private final int validInterfaces;

        // Two attribute_set_t: those that there are, and those that it has itself.
        private final int[] attributes;
        private final int[] ownAttributes;

        Format(String name, int type, int subtype, int tag, int signature, int blockSize, int ioBlockSize, int capabilities, int validCapabilities,
               int validInterfaces, int[] attributes, int[] ownAttributes) {
            this.name = name;
            this.type = type;
            this.subtype = subtype;
            this.tag = tag;
            this.signature = signature;
            this.blockSize = blockSize;
            this.ioBlockSize = ioBlockSize;
            this.capabilities = capabilities;
            this.validCapabilities = validCapabilities;
            this.validInterfaces = validInterfaces;
            this.attributes = attributes;
            this.ownAttributes = ownAttributes;
        }

    }

    private final Format format;
    private final String volumeName;
    private final String uuid;
    private final String mountPoint;
    private final String disk;
    private final int device;
    private final int flags;
    private final long blocks;
    private final long freeBlocks;
    private final long availableBlocks;
    private final int files;
    private final int directories;
    private final int interfaces; // what the file system can

    /**
     * @param volumeName null when it has none, as for the uuid
     */
    DarwinVolume(Format format, String volumeName, String uuid, String mountPoint, String disk, int device, int flags, long blocks, long freeBlocks,
                 long availableBlocks, int files, int directories, int interfaces) {
        this.format = format;
        this.volumeName = volumeName;
        this.uuid = uuid;
        this.mountPoint = mountPoint;
        this.disk = disk;
        this.device = device;
        this.flags = flags;
        this.blocks = blocks;
        this.freeBlocks = freeBlocks;
        this.availableBlocks = availableBlocks;
        this.files = files;
        this.directories = directories;
        this.interfaces = interfaces;
    }

    /**
     * @param path one in which /var and /tmp may stand for the directories in /private that they are links to
     */
    public static DarwinVolume of(String path) {
        String resolved = (path.startsWith("/private/") ? path.substring("/private".length()) : path) + '/';
        if (resolved.startsWith("/dev/")) {
            return DEVICES;
        }
        return resolved.startsWith("/var/") || resolved.startsWith("/tmp/") ? DATA : SYSTEM;
    }

    /**
     * @param device as in {@link #getId()}
     * @return null when there is none
     */
    public static DarwinVolume of(int device) {
        for (DarwinVolume volume : values()) {
            if (volume.device == device) {
                return volume;
            }
        }
        return null;
    }

    private static final String CONTAINERS = "/var/mobile/Containers/Data/";

    /**
     * @param path in the volume of the data
     * @return what a file has that the guest did not give a protection class to
     */
    static int getProtectionClass(String path, boolean directory) {
        String resolved = path.startsWith("/private/") ? path.substring("/private".length()) : path;
        if (resolved.startsWith(CONTAINERS)) {
            return DarwinFileIO.PROTECTION_CLASS_C; // as the one of an application is made
        }
        boolean temporary = (resolved + "/").startsWith("/var/tmp/") || (resolved + "/").startsWith("/tmp/");
        return directory && !temporary ? 0 : DarwinFileIO.PROTECTION_CLASS_D;
    }

    /**
     * @return the volume that is mounted there, or null
     */
    public static DarwinVolume getMounted(String path) {
        for (DarwinVolume volume : values()) {
            if (volume.mountPoint.equals(path)) {
                return volume;
            }
        }
        return null;
    }

    static boolean isMountPoint(String path) {
        return getMounted(path) != null;
    }

    /**
     * @return null when it has none
     */
    public String getVolumeName() {
        return volumeName;
    }

    public String getMountPoint() {
        return mountPoint;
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
        return new int[]{device, format.type};
    }

    /**
     * What the kernel has for the type of the file system of a vnode.
     */
    int getTag() {
        return format.tag;
    }

    /**
     * @return kTextEncodingMacRoman, or what the kernel gives when the file system has none: kTextEncodingMacUnicode
     */
    int getTextEncoding() {
        return format == Format.HFS ? 0 : 0x7e;
    }

    public void stat(StatFS statFS) {
        statFS.f_bsize = format.blockSize;
        statFS.f_iosize = format.ioBlockSize;
        statFS.f_blocks = blocks;
        statFS.f_bfree = freeBlocks;
        statFS.f_bavail = availableBlocks;
        statFS.f_files = format == Format.HFS ? blocks - 2 : files;
        statFS.f_ffree = availableBlocks;
        statFS.f_fsid = (long) format.type << 32 | device & 0xffffffffL;
        statFS.f_owner = 0;
        statFS.f_type = format.type;
        statFS.f_flags = flags;
        statFS.f_fssubtype = format.subtype;
        statFS.setFsTypeName(format.name);
        statFS.setMntOnName(mountPoint);
        statFS.setMntFromName(disk);
        statFS.pack();
    }

    /**
     * Gives what getattrlist has for one of the ATTR_VOL constants.
     *
     * @return whether it is known
     */
    boolean addAttribute(AttributeBuffer buffer, int attribute) {
        switch (attribute) {
            case DarwinFileIO.ATTR_VOL_FSTYPE:
                buffer.addInt(format.type);
                return true;
            case DarwinFileIO.ATTR_VOL_SIGNATURE:
                buffer.addInt(format.signature);
                return true;
            case DarwinFileIO.ATTR_VOL_SIZE:
                buffer.addLong(blocks * format.blockSize);
                return true;
            case DarwinFileIO.ATTR_VOL_SPACEFREE:
                buffer.addLong(freeBlocks * format.blockSize);
                return true;
            case DarwinFileIO.ATTR_VOL_SPACEAVAIL:
                buffer.addLong(availableBlocks * format.blockSize);
                return true;
            case DarwinFileIO.ATTR_VOL_MINALLOCATION:
            case DarwinFileIO.ATTR_VOL_ALLOCATIONCLUMP:
                buffer.addLong(format.blockSize);
                return true;
            case DarwinFileIO.ATTR_VOL_IOBLOCKSIZE:
                buffer.addInt(format.ioBlockSize);
                return true;
            case DarwinFileIO.ATTR_VOL_OBJCOUNT:
                buffer.addInt(files + directories);
                return true;
            case DarwinFileIO.ATTR_VOL_MAXOBJCOUNT:
                buffer.addInt(format == Format.HFS ? -1 : files);
                return true;
            case DarwinFileIO.ATTR_VOL_MOUNTPOINT:
                buffer.addString(mountPoint);
                return true;
            case DarwinFileIO.ATTR_VOL_MOUNTFLAGS:
                buffer.addInt(flags);
                return true;
            case DarwinFileIO.ATTR_VOL_MOUNTEDDEVICE:
                buffer.addString(disk);
                return true;
            case DarwinFileIO.ATTR_VOL_ENCODINGSUSED:
                buffer.addLong(-1);
                return true;
            case DarwinFileIO.ATTR_VOL_CAPABILITIES:
                addInts(buffer, format.capabilities, interfaces, 0, 0, format.validCapabilities, format.validInterfaces, 0, 0);
                return true;
            case DarwinFileIO.ATTR_VOL_ATTRIBUTES:
                addInts(buffer, format.attributes);
                addInts(buffer, format.ownAttributes);
                return true;
            default:
                return format == Format.HFS && addDiskAttribute(buffer, attribute);
        }
    }

    /**
     * Those that only a disk has.
     */
    private boolean addDiskAttribute(AttributeBuffer buffer, int attribute) {
        switch (attribute) {
            case DarwinFileIO.ATTR_VOL_FILECOUNT:
                buffer.addInt(files);
                return true;
            case DarwinFileIO.ATTR_VOL_DIRCOUNT:
                buffer.addInt(directories);
                return true;
            case DarwinFileIO.ATTR_VOL_NAME:
                buffer.addString(volumeName);
                return true;
            case DarwinFileIO.ATTR_VOL_UUID:
                UUID id = UUID.fromString(uuid);
                buffer.addLong(Long.reverseBytes(id.getMostSignificantBits()));
                buffer.addLong(Long.reverseBytes(id.getLeastSignificantBits()));
                return true;
            default:
                return false;
        }
    }

    private static void addInts(AttributeBuffer buffer, int... values) {
        for (int value : values) {
            buffer.addInt(value);
        }
    }

}
