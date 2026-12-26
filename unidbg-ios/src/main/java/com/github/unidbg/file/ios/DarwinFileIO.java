package com.github.unidbg.file.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.ios.struct.attr.AttrList;
import com.github.unidbg.ios.struct.kernel.StatFS;
import com.sun.jna.Pointer;

public interface DarwinFileIO extends NewFileIO {

    int F_GETFD = 1; /* get file descriptor flags */
    int F_SETFD = 2; /* set file descriptor flags */
    int FD_CLOEXEC = 1; /* close-on-exec flag */

    int F_DUPFD_CLOEXEC = 67; /* duplicate file descriptor with close-on-exec set */
    int F_PREALLOCATE = 42; /* Preallocate storage */
    int F_RDADVISE = 44; /* Issue an advisory read async with no copy to user */
    int F_NOCACHE = 48; /* turn data caching off/on for this fd */
    int F_GETPATH = 50; /* return the full path of the fd */
    int F_FULLFSYNC = 51; /* fsync + ask the drive to flush to the media */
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
    int ATTR_CMN_OBJID = 0x00000020;
    int ATTR_CMN_CRTIME = 0x00000200;
    int ATTR_CMN_MODTIME = 0x00000400;
    int ATTR_CMN_ACCTIME = 0x00001000;
    int ATTR_CMN_FNDRINFO = 0x00004000;
    int ATTR_CMN_USERACCESS = 0x00200000; // (used to get the user's access mode to the file).
    int ATTR_CMN_RETURNED_ATTRS = 0x80000000; // It is always the first attribute in the return buffer.

    int ATTR_VOL_INFO = 0x80000000;
    int ATTR_VOL_SPACEUSED = 0x00800000;

    int X_OK = 1;
    int W_OK = 2;
    int R_OK = 4;

    int F_SETLK = 8; /* set record locking information */
    int F_SETLKW = 9; /* F_SETLK; wait if blocked */
    int F_GETPROTECTIONCLASS =	63;	/* Get the protection class of a file from the EA, returns int */
    int F_SETPROTECTIONCLASS =	64; /* Set the protection class of a file for the EA, requires int */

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

    /**
     * @return what the file has besides its content, null for what has no name in the file system, like a pipe
     */
    @Override
    DarwinInode getInode(Emulator<?> emulator);

}
