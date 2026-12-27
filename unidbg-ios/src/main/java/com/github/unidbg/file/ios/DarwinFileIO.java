package com.github.unidbg.file.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.ios.struct.attr.AttrList;
import com.github.unidbg.ios.struct.kernel.StatFS;
import com.sun.jna.Pointer;

public interface DarwinFileIO extends NewFileIO {

    int FD_CLOEXEC = 1; /* close-on-exec flag */

    int F_DUPFD_CLOEXEC = 67; /* duplicate file descriptor with close-on-exec set */
    int F_PREALLOCATE = 42; /* Preallocate storage */
    int F_RDADVISE = 44; /* Issue an advisory read async with no copy to user */
    int F_NOCACHE = 48; /* turn data caching off/on for this fd */
    int F_GETPATH = 50; /* return the full path of the fd */
    int F_FULLFSYNC = 51; /* fsync + ask the drive to flush to the media */
    int F_BARRIERFSYNC = 85; /* fsync + issue barrier to drive */
    int F_SETCONFINED = 95; /* "confine" OFD to process */
    int F_GETCONFINED = 96; /* is-fd-confined? */
    int F_SINGLE_WRITER = 76; /* file being written to a by single writer... if throttling enabled, writes */

    /*
     * Vnode types.  VNON means no type.
     */
    enum vtype	{ VNON, VREG, VDIR, VBLK, VCHR, VLNK, VSOCK, VFIFO, VBAD, VSTR, VCPLX };

    int ATTR_BIT_MAP_COUNT = 5;
    int ATTR_CMN_NAME = 0x00000001;
    int ATTR_CMN_DEVID = 0x00000002;
    int ATTR_CMN_FSID = 0x00000004;
    int ATTR_CMN_OBJTYPE = 0x00000008;
    int ATTR_CMN_OBJTAG = 0x00000010;
    int ATTR_CMN_OBJID = 0x00000020;
    int ATTR_CMN_OBJPERMANENTID = 0x00000040;
    int ATTR_CMN_PAROBJID = 0x00000080;
    int ATTR_CMN_CRTIME = 0x00000200;
    int ATTR_CMN_MODTIME = 0x00000400;
    int ATTR_CMN_CHGTIME = 0x00000800;
    int ATTR_CMN_ACCTIME = 0x00001000;
    int ATTR_CMN_BKUPTIME = 0x00002000;
    int ATTR_CMN_FNDRINFO = 0x00004000;
    int ATTR_CMN_OWNERID = 0x00008000;
    int ATTR_CMN_GRPID = 0x00010000;
    int ATTR_CMN_ACCESSMASK = 0x00020000;
    int ATTR_CMN_FLAGS = 0x00040000;
    int ATTR_CMN_USERACCESS = 0x00200000; // (used to get the user's access mode to the file).
    int ATTR_CMN_EXTENDED_SECURITY = 0x00400000;
    int ATTR_CMN_UUID = 0x00800000;
    int ATTR_CMN_GRPUUID = 0x01000000;
    int ATTR_CMN_FILEID = 0x02000000;
    int ATTR_CMN_PARENTID = 0x04000000;
    int ATTR_CMN_FULLPATH = 0x08000000;
    int ATTR_CMN_ERROR = 0x20000000;
    int ATTR_CMN_DATA_PROTECT_FLAGS = 0x40000000; // of later kernels than that of iOS 7
    int ATTR_CMN_RETURNED_ATTRS = 0x80000000; // It is always the first attribute in the return buffer.

    int ATTR_VOL_INFO = 0x80000000;
    int ATTR_VOL_FSTYPE = 0x00000001;
    int ATTR_VOL_SIGNATURE = 0x00000002;
    int ATTR_VOL_SIZE = 0x00000004;
    int ATTR_VOL_SPACEFREE = 0x00000008;
    int ATTR_VOL_SPACEAVAIL = 0x00000010;
    int ATTR_VOL_MINALLOCATION = 0x00000020;
    int ATTR_VOL_ALLOCATIONCLUMP = 0x00000040;
    int ATTR_VOL_IOBLOCKSIZE = 0x00000080;
    int ATTR_VOL_OBJCOUNT = 0x00000100;
    int ATTR_VOL_FILECOUNT = 0x00000200;
    int ATTR_VOL_DIRCOUNT = 0x00000400;
    int ATTR_VOL_MAXOBJCOUNT = 0x00000800;
    int ATTR_VOL_MOUNTPOINT = 0x00001000;
    int ATTR_VOL_NAME = 0x00002000;
    int ATTR_VOL_MOUNTFLAGS = 0x00004000;
    int ATTR_VOL_MOUNTEDDEVICE = 0x00008000;
    int ATTR_VOL_ENCODINGSUSED = 0x00010000;
    int ATTR_VOL_CAPABILITIES = 0x00020000;
    int ATTR_VOL_UUID = 0x00040000;
    int ATTR_VOL_SPACEUSED = 0x00800000;
    int ATTR_VOL_ATTRIBUTES = 0x40000000;

    int ATTR_DIR_LINKCOUNT = 0x00000001;
    int ATTR_DIR_ENTRYCOUNT = 0x00000002;
    int ATTR_DIR_MOUNTSTATUS = 0x00000004;

    int ATTR_FILE_LINKCOUNT = 0x00000001;
    int ATTR_FILE_TOTALSIZE = 0x00000002;
    int ATTR_FILE_ALLOCSIZE = 0x00000004;
    int ATTR_FILE_IOBLOCKSIZE = 0x00000008;
    int ATTR_FILE_DEVTYPE = 0x00000020;
    int ATTR_FILE_DATALENGTH = 0x00000200;
    int ATTR_FILE_DATAALLOCSIZE = 0x00000400;
    int ATTR_FILE_RSRCLENGTH = 0x00001000;
    int ATTR_FILE_RSRCALLOCSIZE = 0x00002000;

    int X_OK = 1;
    int W_OK = 2;
    int R_OK = 4;
    int _EXECUTE_OK = 1 << 11; // X_OK of accessx_np

    int F_GETLK = 7; /* get record locking information */
    int F_SETLK = 8; /* set record locking information */
    int F_SETLKW = 9; /* F_SETLK; wait if blocked */
    int F_GETPROTECTIONCLASS =	63;	/* Get the protection class of a file from the EA, returns int */
    int F_SETPROTECTIONCLASS =	64; /* Set the protection class of a file for the EA, requires int */

    int PROTECTION_CLASS_C = 3; // NSFileProtectionCompleteUntilFirstUserAuthentication
    int PROTECTION_CLASS_D = 4; // NSFileProtectionNone
    int PROTECTION_CLASS_F = 5;

    int XATTR_NOFOLLOW =   0x0001;     /* Don't follow symbolic links */
    int XATTR_CREATE =     0x0002;     /* set the value, fail if attr already exists */
    int XATTR_REPLACE =    0x0004;     /* set the value, fail if attr does not exist */

    int POLLPRI = 0x2;
    int POLLRDNORM = 0x40;
    int POLLRDBAND = 0x80;
    int POLLWRBAND = 0x100;

    /**
     * Only in {@link #getPollEvents()}, which tells here what the kevent filters of the file do, and not what poll makes of
     * that. With POLLIN: nothing more comes. With POLLOUT: nothing can be written any more.
     */
    int INPUT_ENDED = 0x10000;
    int OUTPUT_ENDED = 0x20000;

    int fstat(Emulator<?> emulator, StatStructure stat);

    int fstatfs(StatFS statFS);

    int getattrlist(Emulator<?> emulator, AttrList attrList, Pointer attrBuf, int attrBufSize);
    int setattrlist(Emulator<?> emulator, AttrList attrList, Pointer attrBuf, int attrBufSize);

    int getdirentries64(Pointer buf, int bufSize);

    PathLimits getPathLimits();

    /**
     * @return what the file has besides its content, null for what has no name in the file system, like a pipe
     */
    @Override
    DarwinInode getInode(Emulator<?> emulator);

}
