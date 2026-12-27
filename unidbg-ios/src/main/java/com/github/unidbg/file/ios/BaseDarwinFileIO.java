package com.github.unidbg.file.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.BaseFileIO;
import com.github.unidbg.ios.DarwinSyscall;
import com.github.unidbg.ios.struct.attr.AttrList;
import com.github.unidbg.ios.struct.attr.AttributeSet;
import com.github.unidbg.ios.struct.kernel.StatFS;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.struct.TimeSpec;
import com.sun.jna.Pointer;
import org.apache.commons.io.FilenameUtils;

import java.nio.file.attribute.FileTime;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

public abstract class BaseDarwinFileIO extends BaseFileIO implements DarwinFileIO {

    public BaseDarwinFileIO(int oflags) {
        super(oflags);
    }

    public int fstat(Emulator<?> emulator, StatStructure stat) {
        throw new UnsupportedOperationException(getClass().getName());
    }

    /**
     * That of the path. A file on the host has another one, which follows it to another name.
     */
    @Override
    public DarwinInode getInode(Emulator<?> emulator) {
        return ((DarwinFileSystem) emulator.getFileSystem()).getInode(getPath());
    }

    /**
     * @return where it is by now, without symbolic links
     */
    private String getFullPath(Emulator<?> emulator) {
        return ((DarwinFileSystem) emulator.getFileSystem()).getPath(this);
    }

    private static final int FLOCK_TYPE = 20; // the offset of l_type in a struct flock
    private static final short F_UNLCK = 2;

    private static boolean isFileCommand(int cmd) {
        switch (cmd) {
            case F_GETLK:
            case F_SETLK:
            case F_SETLKW:
            case F_PREALLOCATE:
            case F_RDADVISE:
            case F_NOCACHE:
            case F_GETPATH:
            case F_FULLFSYNC:
            case F_BARRIERFSYNC:
            case F_SETPROTECTIONCLASS:
            case F_GETPROTECTIONCLASS:
            case F_SINGLE_WRITER:
                return true;
            default:
                return false;
        }
    }

    @Override
    public int fcntl(Emulator<?> emulator, int cmd, long arg) {
        if (isFileCommand(cmd) && getInode(emulator) == null) {
            return -UnixEmulator.EBADF;
        }
        if (cmd == F_NOCACHE || cmd == F_RDADVISE) {
            return 0;
        }
        if (cmd == F_GETLK) {
            Objects.requireNonNull(UnidbgPointer.pointer(emulator, arg)).setShort(FLOCK_TYPE, F_UNLCK); // no other process holds a lock
            return 0;
        }
        if (cmd == F_SETLK) {
            return 0;
        }
        if (cmd == F_SETLKW) {
            return 0;
        }
        if (cmd == F_SETPROTECTIONCLASS) {
            return setProtectionClass(emulator, (int) arg);
        }
        if (cmd == F_GETPROTECTIONCLASS) {
            int error = checkProtected(emulator);
            return error == 0 ? getInode(emulator).getProtectionClass(getFullPath(emulator)) : error;
        }
        if(cmd == F_SINGLE_WRITER) {
            return 0;
        }
        if (cmd == F_PREALLOCATE || cmd == F_FULLFSYNC || cmd == F_BARRIERFSYNC) {
            return 0;
        }
        if (cmd == F_GETPATH) {
            UnidbgPointer buffer = UnidbgPointer.pointer(emulator, arg);
            if (buffer == null) {
                return -UnixEmulator.EFAULT;
            }
            buffer.setString(0, getFullPath(emulator));
            return 0;
        }

        return super.fcntl(emulator, cmd, arg);
    }

    /**
     * @return 0 when the file has a protection class, or a negative errno
     */
    private int checkProtected(Emulator<?> emulator) {
        vtype type = getType(emulator);
        if (getPathLimits() != PathLimits.FILE || (type != vtype.VREG && type != vtype.VDIR)) {
            return -UnixEmulator.EBADF;
        }
        return DarwinVolume.of(getPath()) == DarwinVolume.DATA ? 0 : -DarwinSyscall.ENOTSUP;
    }

    /**
     * No class is for a directory only, and the last one for a file.
     */
    private int setProtectionClass(Emulator<?> emulator, int protectionClass) {
        int error = checkProtected(emulator);
        if (error != 0) {
            return error;
        }
        int directory = getType(emulator) == vtype.VDIR ? 1 : 0;
        if (protectionClass < 1 - directory || protectionClass > PROTECTION_CLASS_F - directory) {
            return -UnixEmulator.EINVAL;
        }
        getInode(emulator).setProtectionClass(protectionClass);
        return 0;
    }

    @Override
    public int fstatfs(StatFS statFS) {
        DarwinVolume.of(getPath()).stat(statFS);
        return 0;
    }

    protected vtype getType(Emulator<?> emulator) {
        return vtype.VREG;
    }

    // The groups of attributes in the order of an attribute_set_t.
    private static final int COMMON_GROUP = 0;
    private static final int VOLUME_GROUP = 1;
    private static final int DIRECTORY_GROUP = 2;
    private static final int FILE_GROUP = 3;

    @Override
    public int getattrlist(Emulator<?> emulator, AttrList attrList, Pointer attrBuf, int attrBufSize) {
        if (getInode(emulator) == null) {
            return -UnixEmulator.EINVAL;
        }
        if (attrList.bitmapcount != ATTR_BIT_MAP_COUNT) {
            throw new UnsupportedOperationException("bitmapcount=" + attrList.bitmapcount);
        }
        if (attrBufSize < 4) {
            return -UnixEmulator.ERANGE; // not even for the length
        }
        byte[] data = getAttributes(emulator, attrList.attributeSet, false);
        if (data == null) {
            return -UnixEmulator.EINVAL;
        }
        attrBuf.write(0, data, 0, Math.min(data.length, attrBufSize)); // the length is that of all of it anyway
        return 0;
    }

    /**
     * @param withError whether to have ATTR_CMN_ERROR among them although there is none
     * @return null when one of them is not known
     */
    public final byte[] getAttributes(Emulator<?> emulator, AttributeSet set, boolean withError) {
        StatStructure stat = new FileStatus();
        fstat(emulator, stat);
        if (set.volattr != 0 && ((set.dirattr | set.fileattr | set.forkattr) != 0 || (set.commonattr & (ATTR_CMN_FILEID | ATTR_CMN_FULLPATH)) != 0)) {
            return null;
        }
        boolean tellsGiven = (set.commonattr & ATTR_CMN_RETURNED_ATTRS) != 0;
        int[] asked = {set.commonattr & ~ATTR_CMN_RETURNED_ATTRS, set.volattr & ~ATTR_VOL_INFO, set.dirattr, set.fileattr, set.forkattr};
        asked[getType(emulator) == vtype.VDIR ? FILE_GROUP : DIRECTORY_GROUP] = 0; // the kernel leaves them out
        int[] given = new int[asked.length];
        AttributeBuffer buffer = new AttributeBuffer(emulator.is64Bit());
        if (tellsGiven) {
            asked[COMMON_GROUP] &= ~ATTR_CMN_EXTENDED_SECURITY; // no file has an access control list
            buffer.addReturnedAttributes();
            if (withError && (asked[COMMON_GROUP] & ATTR_CMN_ERROR) != 0) { // before all others
                buffer.addInt(0);
                given[COMMON_GROUP] |= ATTR_CMN_ERROR;
            }
        }
        for (int group = 0; group < asked.length; group++) {
            for (int bit = 0; bit < Integer.SIZE; bit++) {
                int attribute = asked[group] & (1 << bit);
                if (attribute != 0 && addAttribute(emulator, buffer, stat, group, attribute)) {
                    given[group] |= attribute;
                }
            }
        }
        if (tellsGiven) {
            given[COMMON_GROUP] |= ATTR_CMN_RETURNED_ATTRS;
            buffer.setReturnedAttributes(given);
        } else if (!Arrays.equals(asked, given)) {
            return null;
        }
        return buffer.toByteArray();
    }

    @Override
    public PathLimits getPathLimits() {
        return PathLimits.FILE;
    }

    /**
     * @return whether it is known
     */
    private boolean addAttribute(Emulator<?> emulator, AttributeBuffer buffer, StatStructure stat, int group, int attribute) {
        switch (group) {
            case COMMON_GROUP:
                return addCommonAttribute(emulator, buffer, stat, attribute);
            case VOLUME_GROUP:
                return addVolumeAttribute(buffer, attribute);
            case DIRECTORY_GROUP:
                return addDirectoryAttribute(emulator, buffer, stat, attribute);
            case FILE_GROUP:
                return addFileAttribute(emulator, buffer, stat, attribute);
            default:
                return false;
        }
    }

    private static final int DISK_ATTRIBUTES = ATTR_CMN_CRTIME | ATTR_CMN_BKUPTIME; // which the volume of the devices does not have

    private boolean addCommonAttribute(Emulator<?> emulator, AttributeBuffer buffer, StatStructure stat, int attribute) {
        if ((attribute & DISK_ATTRIBUTES) != 0 && DarwinVolume.of(getPath()) == DarwinVolume.DEVICES) {
            return false;
        }
        DarwinInode inode = getInode(emulator);
        switch (attribute) {
            case ATTR_CMN_NAME:
                buffer.addString(FilenameUtils.getName(getFullPath(emulator)));
                return true;
            case ATTR_CMN_DEVID:
                buffer.addInt(stat.st_dev);
                return true;
            case ATTR_CMN_FSID:
                for (int value : DarwinVolume.of(getPath()).getId()) {
                    buffer.addInt(value);
                }
                return true;
            case ATTR_CMN_OBJTYPE:
                buffer.addInt(getType(emulator).ordinal());
                return true;
            case ATTR_CMN_OBJTAG:
                buffer.addInt(DarwinVolume.of(getPath()).getTag());
                return true;
            case ATTR_CMN_OBJID: // with the generation, which is 0
            case ATTR_CMN_OBJPERMANENTID:
            case ATTR_CMN_FILEID:
                buffer.addLong(inode.getNumber());
                return true;
            case ATTR_CMN_PAROBJID:
            case ATTR_CMN_PARENTID:
                buffer.addLong(((DarwinFileSystem) emulator.getFileSystem()).getParentNumber(getFullPath(emulator)));
                return true;
            case ATTR_CMN_CRTIME:
                buffer.addTime(inode.getBirthTime());
                return true;
            case ATTR_CMN_MODTIME:
                buffer.addTime(inode.getModifyTime());
                return true;
            case ATTR_CMN_CHGTIME:
                buffer.addTime(inode.getChangeTime());
                return true;
            case ATTR_CMN_ACCTIME:
                buffer.addTime(inode.getAccessTime());
                return true;
            case ATTR_CMN_BKUPTIME:
                buffer.addTime(FileTime.fromMillis(0)); // there never was a backup
                return true;
            case ATTR_CMN_FNDRINFO:
                byte[] info = inode.getXattr(DarwinInode.FINDER_INFO);
                buffer.addBytes(info == null ? new byte[DarwinInode.FINDER_INFO_SIZE] : info);
                return true;
            case ATTR_CMN_OWNERID:
                buffer.addInt(stat.st_uid);
                return true;
            case ATTR_CMN_GRPID:
                buffer.addInt(stat.st_gid);
                return true;
            case ATTR_CMN_ACCESSMASK:
                buffer.addInt(stat.st_mode & 0xffff);
                return true;
            case ATTR_CMN_FLAGS:
                buffer.addInt(stat.st_flags);
                return true;
            case ATTR_CMN_USERACCESS:
                vtype type = getType(emulator);
                boolean executable = type == vtype.VDIR || (type != vtype.VCHR && !inode.isNotExecutable());
                buffer.addInt(executable ? X_OK | W_OK | R_OK : W_OK | R_OK);
                return true;
            case ATTR_CMN_EXTENDED_SECURITY:
                buffer.addEmptyReference();
                return true;
            case ATTR_CMN_UUID:
            case ATTR_CMN_GRPUUID:
                buffer.addBytes(new byte[16]); // there is none
                return true;
            case ATTR_CMN_DATA_PROTECT_FLAGS:
                if (checkProtected(emulator) != 0) {
                    return false;
                }
                buffer.addInt(getInode(emulator).getProtectionClass(getFullPath(emulator)));
                return true;
            case ATTR_CMN_FULLPATH:
                buffer.addString(getFullPath(emulator));
                return true;
            default:
                return false;
        }
    }

    private boolean addVolumeAttribute(AttributeBuffer buffer, int attribute) {
        if (attribute == ATTR_VOL_SPACEUSED) {
            buffer.addLong(getVolSpaceUsed());
            return true;
        }
        return DarwinVolume.of(getPath()).addAttribute(buffer, attribute);
    }

    private static final int DIR_MNTSTATUS_MNTPOINT = 1;

    private boolean addDirectoryAttribute(Emulator<?> emulator, AttributeBuffer buffer, StatStructure stat, int attribute) {
        switch (attribute) {
            case ATTR_DIR_LINKCOUNT:
                buffer.addInt(1); // unlike what stat has
                return true;
            case ATTR_DIR_ENTRYCOUNT:
                buffer.addInt((int) (stat.st_size / DarwinInode.DIRECTORY_ENTRY_SIZE) - 2); // without "." and ".."
                return true;
            case ATTR_DIR_MOUNTSTATUS:
                buffer.addInt(DarwinVolume.isMountPoint(getFullPath(emulator)) ? DIR_MNTSTATUS_MNTPOINT : 0);
                return true;
            default:
                return false;
        }
    }

    private boolean addFileAttribute(Emulator<?> emulator, AttributeBuffer buffer, StatStructure stat, int attribute) {
        switch (attribute) {
            case ATTR_FILE_LINKCOUNT:
                buffer.addInt(stat.st_nlink);
                return true;
            case ATTR_FILE_TOTALSIZE:
                buffer.addLong(stat.st_size + getResourceSize(emulator));
                return true;
            case ATTR_FILE_ALLOCSIZE:
                buffer.addLong(DarwinInode.getAllocatedSize(stat.st_size) + DarwinInode.getAllocatedSize(getResourceSize(emulator)));
                return true;
            case ATTR_FILE_IOBLOCKSIZE:
                buffer.addInt(stat.st_blksize);
                return true;
            case ATTR_FILE_DEVTYPE:
                buffer.addInt(stat.st_rdev);
                return true;
            case ATTR_FILE_DATALENGTH:
                buffer.addLong(stat.st_size);
                return true;
            case ATTR_FILE_DATAALLOCSIZE:
                buffer.addLong(DarwinInode.getAllocatedSize(stat.st_size));
                return true;
            case ATTR_FILE_RSRCLENGTH:
                buffer.addLong(getResourceSize(emulator));
                return true;
            case ATTR_FILE_RSRCALLOCSIZE:
                buffer.addLong(DarwinInode.getAllocatedSize(getResourceSize(emulator)));
                return true;
            default:
                return false;
        }
    }

    private long getResourceSize(Emulator<?> emulator) {
        byte[] fork = getInode(emulator).getXattr("com.apple.ResourceFork");
        return fork == null ? 0 : fork.length;
    }

    protected long getVolSpaceUsed() {
        return 0x123456789abL;
    }

    private static final int TIME_ATTRIBUTES = ATTR_CMN_CRTIME | ATTR_CMN_MODTIME | ATTR_CMN_CHGTIME | ATTR_CMN_ACCTIME | ATTR_CMN_BKUPTIME;
    private static final int INT_ATTRIBUTES = ATTR_CMN_OWNERID | ATTR_CMN_GRPID | ATTR_CMN_ACCESSMASK | ATTR_CMN_FLAGS | ATTR_CMN_DATA_PROTECT_FLAGS;

    private static final int REFERENCE_SIZE = 8; // where something of variable length is, from there on, and how long it is
    private static final int ACL_ENTRY_COUNT = 36; // where it is in a kauth_filesec
    private static final int NO_ACL = -1;

    @Override
    public int setattrlist(Emulator<?> emulator, AttrList attrList, Pointer attrBuf, int attrBufSize) {
        DarwinInode inode = getInode(emulator);
        if (inode == null) {
            return -UnixEmulator.EINVAL;
        }
        if (attrList.bitmapcount != ATTR_BIT_MAP_COUNT) {
            throw new UnsupportedOperationException("bitmapcount=" + attrList.bitmapcount);
        }
        AttributeSet set = attrList.attributeSet;
        int attributes = set.commonattr;
        if ((attributes & ~(TIME_ATTRIBUTES | INT_ATTRIBUTES | ATTR_CMN_FNDRINFO | ATTR_CMN_EXTENDED_SECURITY)) != 0 || (set.volattr | set.dirattr | set.fileattr | set.forkattr) != 0) {
            return -UnixEmulator.EINVAL;
        }
        int size = Integer.bitCount(attributes & TIME_ATTRIBUTES) * emulator.getPointerSize() * 2 + Integer.bitCount(attributes & INT_ATTRIBUTES) * 4
                + ((attributes & ATTR_CMN_FNDRINFO) == 0 ? 0 : DarwinInode.FINDER_INFO_SIZE)
                + ((attributes & ATTR_CMN_EXTENDED_SECURITY) == 0 ? 0 : REFERENCE_SIZE);
        if (attrBufSize < size) {
            return -UnixEmulator.EINVAL;
        }
        Pointer pointer = attrBuf; // without a length before the first one
        for (int bit = 0; bit < Integer.SIZE; bit++) {
            int attribute = attributes & (1 << bit);
            if ((attribute & TIME_ATTRIBUTES) != 0) {
                TimeSpec time = TimeSpec.createTimeSpec(emulator, pointer);
                setTime(inode, attribute, FileTime.from(time.toNanos(), TimeUnit.NANOSECONDS));
                pointer = pointer.share(time.size());
            } else if (attribute == ATTR_CMN_FNDRINFO) {
                inode.setXattr(DarwinInode.FINDER_INFO, pointer.getByteArray(0, DarwinInode.FINDER_INFO_SIZE));
                pointer = pointer.share(DarwinInode.FINDER_INFO_SIZE);
            } else if (attribute == ATTR_CMN_EXTENDED_SECURITY) {
                if (pointer.getInt(pointer.getInt(0) + ACL_ENTRY_COUNT) != NO_ACL) {
                    return -UnixEmulator.EINVAL; // files have none here
                }
                pointer = pointer.share(REFERENCE_SIZE);
            } else if (attribute == ATTR_CMN_DATA_PROTECT_FLAGS) {
                int error = setProtectionClass(emulator, pointer.getInt(0));
                if (error != 0) {
                    return error;
                }
            } else if (attribute != 0) {
                setInt(inode, attribute, pointer.getInt(0));
                pointer = pointer.share(4);
            }
        }
        return 0;
    }

    private static void setTime(DarwinInode inode, int attribute, FileTime time) {
        switch (attribute) {
            case ATTR_CMN_CRTIME:
                inode.setBirthTime(time);
                break;
            case ATTR_CMN_MODTIME:
                inode.setTimes(null, time);
                break;
            case ATTR_CMN_ACCTIME:
                inode.setTimes(time, null);
                break;
            default: // that of the change, which the kernel sets itself, and that of a backup
                break;
        }
    }

    private static void setInt(DarwinInode inode, int attribute, int value) {
        switch (attribute) {
            case ATTR_CMN_OWNERID:
                inode.setOwner(value, -1);
                break;
            case ATTR_CMN_GRPID:
                inode.setOwner(-1, value);
                break;
            case ATTR_CMN_ACCESSMASK:
                inode.setMode(value & 07777);
                break;
            case ATTR_CMN_FLAGS:
                inode.setFlags(value);
                break;
            default:
                throw new IllegalArgumentException("attribute=0x" + Integer.toHexString(attribute));
        }
    }

    /**
     * What stat has for a character device.
     *
     * @param device the number, with the major one in the upper eight bits
     */
    protected final int statDevice(Emulator<?> emulator, StatStructure stat, int device) {
        getInode(emulator).stat(stat, getPath(), IO.S_IFCHR, 1, 0);
        stat.st_rdev = device;
        stat.st_blksize = 0x10000;
        stat.pack();
        return 0;
    }

    /**
     * What lseek does with a file that has an offset.
     *
     * @return the new offset, or a negative errno
     */
    protected static long getOffset(long position, long length, long offset, int whence) {
        long start;
        switch (whence) {
            case SEEK_SET:
                start = 0;
                break;
            case SEEK_CUR:
                start = position;
                break;
            case SEEK_END:
                start = length;
                break;
            default:
                return -UnixEmulator.EINVAL;
        }
        return start + offset < 0 ? -UnixEmulator.EINVAL : start + offset;
    }

    protected final boolean isReadable() {
        return (oflags & IOConstants.O_ACCMODE) != IOConstants.O_WRONLY;
    }

    protected final boolean isWritable() {
        return (oflags & IOConstants.O_ACCMODE) != IOConstants.O_RDONLY;
    }

    @Override
    public int pread(Backend backend, Pointer buffer, int count, long offset) {
        return !isReadable() && lseek(0, SEEK_CUR) >= 0 ? -UnixEmulator.EBADF : super.pread(backend, buffer, count, offset);
    }

    @Override
    public int getdirentries64(Pointer buf, int bufSize) {
        throw new UnsupportedOperationException(getClass().getName());
    }

    @Override
    protected void setFlags(long arg) {
        final int flags = IOConstants.O_APPEND | IOConstants.O_NONBLOCK; // how the file was opened stays
        oflags = oflags & ~flags | (int) arg & flags;
    }

    @Override
    protected int getMmapError() {
        return -UnixEmulator.EINVAL;
    }

}
