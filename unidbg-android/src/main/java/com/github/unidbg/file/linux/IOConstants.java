package com.github.unidbg.file.linux;

public interface IOConstants {

    int O_RDONLY = 0;
    int O_WRONLY = 1;
    int O_RDWR = 2;
    int O_ACCMODE = 3; /* mask for the three above */
    int O_CREAT = 0x40;
    int O_EXCL = 0x80;
    int O_TRUNC = 0x200;
    int O_APPEND = 0x400;
    int O_NONBLOCK = 0x800;
    int O_DIRECTORY = 0x4000; /* this and the next one have other values on x86 */
    int O_NOFOLLOW = 0x8000;
    int O_CLOEXEC = 0x80000;
    int O_PATH = 0x200000; /* only for calls about the file, not for its content */

}
