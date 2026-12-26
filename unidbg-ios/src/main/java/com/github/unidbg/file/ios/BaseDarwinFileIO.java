package com.github.unidbg.file.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.BaseFileIO;
import com.github.unidbg.ios.file.DirectoryFileIO;
import com.github.unidbg.ios.struct.attr.*;
import com.github.unidbg.ios.struct.kernel.StatFS;
import com.github.unidbg.pointer.UnidbgStructure;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.struct.TimeSpec;
import com.sun.jna.Pointer;
import org.apache.commons.io.FilenameUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.nio.file.attribute.FileTime;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

public abstract class BaseDarwinFileIO extends BaseFileIO implements DarwinFileIO {

    private static final Logger log = LoggerFactory.getLogger(BaseDarwinFileIO.class);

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

    private int protectionClass;

    @Override
    public int fcntl(Emulator<?> emulator, int cmd, long arg) {
        if (cmd == F_NOCACHE || cmd == F_RDADVISE) {
            return 0;
        }
        if (cmd == F_SETLK) {
            return 0;
        }
        if (cmd == F_SETLKW) {
            return 0;
        }
        if (cmd == F_SETPROTECTIONCLASS) {
            protectionClass = (int) arg;
            return 0;
        }
        if (cmd == F_GETPROTECTIONCLASS) {
            return protectionClass;
        }
        if(cmd == F_SINGLE_WRITER) {
            return 0;
        }
        if (cmd == F_PREALLOCATE || cmd == F_FULLFSYNC) {
            return 0;
        }

        return super.fcntl(emulator, cmd, arg);
    }

    @Override
    public int fstatfs(StatFS statFS) {
        DarwinVolume.of(getPath()).stat(statFS);
        return 0;
    }

    protected vtype getType(Emulator<?> emulator) {
        return vtype.VREG;
    }

    @Override
    public int getattrlist(Emulator<?> emulator, AttrList attrList, Pointer attrBuf, int attrBufSize) {
        if (attrList.bitmapcount != ATTR_BIT_MAP_COUNT) {
            throw new UnsupportedOperationException("bitmapcount=" + attrList.bitmapcount);
        }
        AttributeSet attributeSet = attrList.attributeSet;
        Pointer pointer = attrBuf.share(4);
        List<UnidbgStructure> list = new ArrayList<>();
        List<AttrReference> attrReferenceList = new ArrayList<>();
        AttributeSet returnedAttributeSet = null;
        if ((attributeSet.commonattr & ATTR_CMN_RETURNED_ATTRS) != 0) {
            returnedAttributeSet = new AttributeSet(pointer);
            pointer = pointer.share(returnedAttributeSet.size());
            list.add(returnedAttributeSet);
            attributeSet.commonattr &= ~ATTR_CMN_RETURNED_ATTRS;
        }
        if((attributeSet.commonattr & ATTR_CMN_NAME) != 0) {
            String name = FilenameUtils.getName(getPath());
            byte[] bytes = name.getBytes(StandardCharsets.UTF_8);
            AttrReference attrReference = new AttrReference(pointer, bytes);
            attrReferenceList.add(attrReference);
            pointer = pointer.share(attrReference.size());
            list.add(attrReference);
            attributeSet.commonattr &= ~ATTR_CMN_NAME;
            if (returnedAttributeSet != null) {
                returnedAttributeSet.commonattr |= ATTR_CMN_NAME;
            }
        }
        if((attributeSet.commonattr & ATTR_CMN_DEVID) != 0) {
            Dev dev = new Dev(pointer);
            dev.dev = DarwinVolume.of(getPath()).getDevice();
            pointer = pointer.share(dev.size());
            list.add(dev);
            attributeSet.commonattr &= ~ATTR_CMN_DEVID;
            if (returnedAttributeSet != null) {
                returnedAttributeSet.commonattr |= ATTR_CMN_DEVID;
            }
        }
        if((attributeSet.commonattr & ATTR_CMN_FSID) != 0) {
            Fsid fsid = new Fsid(pointer);
            fsid.val = DarwinVolume.of(getPath()).getId();
            pointer = pointer.share(fsid.size());
            list.add(fsid);
            attributeSet.commonattr &= ~ATTR_CMN_FSID;
            if (returnedAttributeSet != null) {
                returnedAttributeSet.commonattr |= ATTR_CMN_FSID;
            }
        }
        if((attributeSet.commonattr & ATTR_CMN_OBJTYPE) != 0) {
            ObjType objType = new ObjType(pointer);
            objType.type = getType(emulator).ordinal();
            pointer = pointer.share(objType.size());
            list.add(objType);
            attributeSet.commonattr &= ~ATTR_CMN_OBJTYPE;
            if (returnedAttributeSet != null) {
                returnedAttributeSet.commonattr |= ATTR_CMN_OBJTYPE;
            }
        }
        if((attributeSet.commonattr & ATTR_CMN_OBJID) != 0) {
            ObjId objId = new ObjId(pointer);
            objId.fid_objno = (int) getInode(emulator).getNumber();
            objId.fid_generation = 0;
            pointer = pointer.share(objId.size());
            list.add(objId);
            attributeSet.commonattr &= ~ATTR_CMN_OBJID;
            if (returnedAttributeSet != null) {
                returnedAttributeSet.commonattr |= ATTR_CMN_OBJID;
            }
        }
        if((attributeSet.commonattr & ATTR_CMN_CRTIME) != 0) {
            TimeSpec timeSpec = TimeSpec.createTimeSpec(emulator, pointer);
            timeSpec.setNanos(getInode(emulator).getBirthTime().to(TimeUnit.NANOSECONDS));
            pointer = pointer.share(timeSpec.size());
            list.add(timeSpec);
            attributeSet.commonattr &= ~ATTR_CMN_CRTIME;
            if (returnedAttributeSet != null) {
                returnedAttributeSet.commonattr |= ATTR_CMN_CRTIME;
            }
        }
        if((attributeSet.commonattr & ATTR_CMN_MODTIME) != 0) {
            TimeSpec timeSpec = TimeSpec.createTimeSpec(emulator, pointer);
            timeSpec.setNanos(getInode(emulator).getModifyTime().to(TimeUnit.NANOSECONDS));
            pointer = pointer.share(timeSpec.size());
            list.add(timeSpec);
            attributeSet.commonattr &= ~ATTR_CMN_MODTIME;
            if (returnedAttributeSet != null) {
                returnedAttributeSet.commonattr |= ATTR_CMN_MODTIME;
            }
        }
        if ((attributeSet.commonattr & ATTR_CMN_FNDRINFO) != 0) {
            FinderInfo finderInfo = new FinderInfo(pointer);
            pointer = pointer.share(finderInfo.size());
            list.add(finderInfo);
            attributeSet.commonattr &= ~ATTR_CMN_FNDRINFO;
            if (returnedAttributeSet != null) {
                returnedAttributeSet.commonattr |= ATTR_CMN_FNDRINFO;
            }
        }
        if ((attributeSet.commonattr & ATTR_CMN_USERACCESS) != 0) {
            UserAccess userAccess = new UserAccess(pointer);
            boolean executable = this instanceof DirectoryFileIO || !getInode(emulator).isNotExecutable();
            userAccess.mode = executable ? X_OK | W_OK | R_OK : W_OK | R_OK;
            pointer = pointer.share(userAccess.size());
            list.add(userAccess);
            attributeSet.commonattr &= ~ATTR_CMN_USERACCESS;
            if (returnedAttributeSet != null) {
                returnedAttributeSet.commonattr |= ATTR_CMN_USERACCESS;
            }
        }
        if ((attributeSet.volattr & ATTR_VOL_INFO) != 0) {
            if (returnedAttributeSet == null) {
                returnedAttributeSet = new AttributeSet(pointer);
            }
            attributeSet.volattr &= ~ATTR_VOL_INFO;
        }
        if ((attributeSet.volattr & ATTR_VOL_SPACEUSED) != 0) {
            SpaceUsed spaceUsed = new SpaceUsed(pointer);
            spaceUsed.spaceused = getVolSpaceUsed();
//            pointer = pointer.share(spaceUsed.size());
            list.add(spaceUsed);
            attributeSet.volattr &= ~ATTR_VOL_SPACEUSED;
            if (returnedAttributeSet != null) {
                returnedAttributeSet.volattr |= ATTR_VOL_SPACEUSED;
            }
        }
        if (attributeSet.commonattr != 0 || attributeSet.volattr != 0 ||
                attributeSet.dirattr != 0 || attributeSet.fileattr != 0 ||
                attributeSet.forkattr != 0) {
            if (returnedAttributeSet == null) {
                return -1;
            }
        }
        int len = 0;
        for (UnidbgStructure structure : list) {
            int size = structure.size();
            len += size;
            structure.pack();

            for (AttrReference attrReference : attrReferenceList) {
                attrReference.check(structure, size);
            }
        }
        attrBuf.setInt(0, len + 4);

        for (AttrReference attrReference : attrReferenceList) {
            pointer = attrBuf.share(attrReference.attr_dataoffset + 4);
            attrReference.writeAttr(pointer);
        }

        return 0;
    }

    protected long getVolSpaceUsed() {
        return 0x123456789abL;
    }

    @Override
    public int setattrlist(Emulator<?> emulator, AttrList attrList, Pointer attrBuf, int attrBufSize) {
        if (attrList.bitmapcount != ATTR_BIT_MAP_COUNT) {
            throw new UnsupportedOperationException("bitmapcount=" + attrList.bitmapcount);
        }
        AttributeSet attributeSet = attrList.attributeSet;
        Pointer pointer = attrBuf; // without a length before the first one
        if((attributeSet.commonattr & ATTR_CMN_CRTIME) != 0) {
            TimeSpec timeSpec = TimeSpec.createTimeSpec(emulator, pointer);
            getInode(emulator).setBirthTime(FileTime.from(timeSpec.toNanos(), TimeUnit.NANOSECONDS));
            pointer = pointer.share(timeSpec.size());
            if (log.isDebugEnabled()) {
                log.debug("setattrlist ATTR_CMN_CRTIME timeSpec={}, pointer={}", timeSpec, pointer);
            }
            attributeSet.commonattr &= ~ATTR_CMN_CRTIME;
        }
        if((attributeSet.commonattr & ATTR_CMN_MODTIME) != 0) {
            TimeSpec timeSpec = TimeSpec.createTimeSpec(emulator, pointer);
            getInode(emulator).setTimes(null, FileTime.from(timeSpec.toNanos(), TimeUnit.NANOSECONDS));
            pointer = pointer.share(timeSpec.size());
            if (log.isDebugEnabled()) {
                log.debug("setattrlist ATTR_CMN_MODTIME timeSpec={}, pointer={}", timeSpec, pointer);
            }
            attributeSet.commonattr &= ~ATTR_CMN_MODTIME;
        }
        if ((attributeSet.commonattr & ATTR_CMN_ACCTIME) != 0) {
            TimeSpec timeSpec = TimeSpec.createTimeSpec(emulator, pointer);
            getInode(emulator).setTimes(FileTime.from(timeSpec.toNanos(), TimeUnit.NANOSECONDS), null);
            pointer = pointer.share(timeSpec.size());
            if (log.isDebugEnabled()) {
                log.debug("setattrlist ATTR_CMN_ACCTIME timeSpec={}, pointer={}", timeSpec, pointer);
            }
            attributeSet.commonattr &= ~ATTR_CMN_ACCTIME;
        }
        if ((attributeSet.commonattr & ATTR_CMN_FNDRINFO) != 0) {
            FinderInfo finderInfo = new FinderInfo(pointer);
            pointer = pointer.share(finderInfo.size());
            if (log.isDebugEnabled()) {
                log.debug("setattrlist finderInfo={}, pointer={}", finderInfo, pointer);
            }
            attributeSet.commonattr &= ~ATTR_CMN_FNDRINFO;
        }
        if (attributeSet.commonattr != 0 || attributeSet.volattr != 0 ||
                attributeSet.dirattr != 0 || attributeSet.fileattr != 0 ||
                attributeSet.forkattr != 0) {
            return -1;
        }
        return 0;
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
        long position = lseek(0, SEEK_CUR);
        if (position < 0) {
            return (int) position; // a pipe or a socket
        }
        if (!isReadable()) {
            return -UnixEmulator.EBADF;
        }
        lseek(offset, SEEK_SET);
        int read = read(backend, buffer, count);
        lseek(position, SEEK_SET);
        return read;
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
}
