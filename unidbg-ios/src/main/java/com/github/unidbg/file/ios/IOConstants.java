package com.github.unidbg.file.ios;

public interface IOConstants {

    int O_RDONLY = 0x0000; /* open for reading only */
    int O_WRONLY = 0x0001; /* open for writing only */
    int O_RDWR = 0x0002; /* open for reading and writing */
    int O_ACCMODE = 0x0003; /* mask for the three above */
    int O_NONBLOCK = 0x0004; /* no delay */
    int O_SHLOCK = 0x0010; /* open with shared file lock */
    int O_EXLOCK = 0x0020; /* open with exclusive file lock */
    int O_APPEND = 0x0008; /* set append mode */
    int O_SYNC = 0x0080; /* synch I/O file integrity */
    int O_NOFOLLOW = 0x0100; /* don't follow symlinks */
    int O_CREAT = 0x0200; /* create if nonexistant */
    int O_TRUNC = 0x0400; /* truncate to zero length */
    int O_EXCL = 0x0800; /* error if already exists */

    int O_DIRECTORY = 0x100000;
    int O_SYMLINK = 0x200000; /* allow open of a symlink */
    int O_DSYNC = 0x400000; /* synch I/O data integrity */
    int O_CLOEXEC = 0x1000000; /* implicitly set FD_CLOEXEC */

}
