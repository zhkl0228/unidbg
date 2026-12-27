package com.github.unidbg.unix;

public interface UnixEmulator {

    int EPERM = 1; /* Operation not permitted */
    int ENOENT = 2; /* No such file or directory */
    int ESRCH = 3; /* No such process */
    int EINTR = 4; /* Interrupted system call */
    int EIO = 5; /* I/O error */
    int ENXIO = 6; /* No such device or address */
    int E2BIG = 7; /* Argument list too long */
    int EBADF = 9; /* Bad file descriptor */
    int ECHILD = 10; /* No child processes */
    int EAGAIN = 11; /* Resource temporarily unavailable */
    int ENOMEM = 12; /* Cannot allocate memory */
    int EACCES = 13; /* Permission denied */
    int EFAULT = 14; /* Bad address */
    int EBUSY = 16; /* Device or resource busy */
    int EEXIST = 17; /* File exists */
    int EXDEV = 18; /* Cross-device link */
    int ENODEV = 19; /* No such device */
    int ENOTDIR = 20; /* Not a directory */
    int EISDIR = 21; /* Is a directory */
    int EINVAL = 22; /* Invalid argument */
    int ENOTTY = 25; /* Inappropriate ioctl for device */
    int ENOSPC = 28; /* No space left on device */
    int ESPIPE = 29; /* Illegal seek */
    int EROFS = 30; /* Read-only file system */
    int EPIPE = 32; /* Broken pipe */
    int EDOM = 33; /* Math argument out of domain of function */
    int ERANGE = 34; /* Math result not representable */
    int EDEADLK = 35; /* Resource deadlock would occur */
    int ENAMETOOLONG = 36; /* File name too long */
    int ENOSYS = 38; /* Function not implemented */
    int ENOTEMPTY = 39; /* Directory not empty */
    int ELOOP = 40; /* Too many levels of symbolic links */
    int ENODATA = 61; /* No data available */
    int EOVERFLOW = 75; /* Value too large for defined data type */
    int ENOTSOCK = 88; /* Socket operation on non-socket */
    int EDESTADDRREQ = 89; /* Destination address required */
    int EMSGSIZE = 90; /* Message too long */
    int EPROTOTYPE = 91; /* Protocol wrong type for socket */
    int ENOPROTOOPT = 92; /* Protocol not available */
    int EPROTONOSUPPORT = 93; /* Protocol not supported */
    int ENOATTR = 93; /* Attribute not found: only Darwin has it, this is the number there */
    int ESOCKTNOSUPPORT = 94; /* Socket type not supported */
    int EOPNOTSUPP = 95; /* Operation not supported on transport endpoint */
    int EAFNOSUPPORT = 97; /* Address family not supported by protocol family */
    int EADDRINUSE = 98; /* Address already in use */
    int EADDRNOTAVAIL = 99; /* Cannot assign requested address */
    int ENETUNREACH = 101; /* Network is unreachable */
    int ECONNABORTED = 103; /* Software caused connection abort */
    int ECONNRESET = 104; /* Connection reset by peer */
    int ENOBUFS = 105; /* No buffer space available */
    int EISCONN = 106; /* Transport endpoint is already connected */
    int ENOTCONN = 107; /* Transport endpoint is not connected */
    int ETIMEDOUT = 110; /* Connection timed out */
    int ECONNREFUSED = 111; /* Connection refused */
    int EHOSTUNREACH = 113; /* No route to host */
    int EALREADY = 114; /* Operation already in progress */
    int EINPROGRESS = 115; /* Operation now in progress */
    int ESTALE = 116; /* Stale file handle */
    int EOWNERDEAD = 130; /* Owner died */

}
