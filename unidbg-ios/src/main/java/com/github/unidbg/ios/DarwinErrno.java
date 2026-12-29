package com.github.unidbg.ios;

import com.github.unidbg.unix.UnixEmulator;

/**
 * The errno numbers of Darwin, where they are not those of Linux in {@link UnixEmulator}.
 */
public final class DarwinErrno {

    private static final int LAST_COMMON = 34; // ERANGE

    private DarwinErrno() {
    }

    /**
     * @param errno a number of {@link UnixEmulator}, or {@link DarwinSyscall#ENOTSUP} or {@link DarwinSyscall#EBADEXEC}, 0 for none
     */
    public static int fromLinux(int errno) {
        switch (errno) {
            case UnixEmulator.EDEADLK:
                return 11;
            case UnixEmulator.EAGAIN:
                return 35;
            case UnixEmulator.EINPROGRESS:
                return 36;
            case UnixEmulator.EALREADY:
                return 37;
            case UnixEmulator.ENOTSOCK:
                return 38;
            case UnixEmulator.EDESTADDRREQ:
                return 39;
            case UnixEmulator.EMSGSIZE:
                return 40;
            case UnixEmulator.EPROTOTYPE:
                return 41;
            case UnixEmulator.ENOPROTOOPT:
                return 42;
            case UnixEmulator.EPROTONOSUPPORT:
                return 43;
            case UnixEmulator.ESOCKTNOSUPPORT:
                return 44;
            case UnixEmulator.EAFNOSUPPORT:
                return 47;
            case UnixEmulator.EADDRINUSE:
                return DarwinSyscall.EADDRINUSE;
            case UnixEmulator.EADDRNOTAVAIL:
                return 49;
            case UnixEmulator.ENETUNREACH:
                return 51;
            case UnixEmulator.ECONNABORTED:
                return 53;
            case UnixEmulator.ECONNRESET:
                return 54;
            case UnixEmulator.ENOBUFS:
                return 55;
            case UnixEmulator.EISCONN:
                return 56;
            case UnixEmulator.ENOTCONN:
                return 57;
            case UnixEmulator.ETIMEDOUT:
                return DarwinSyscall.ETIMEDOUT;
            case UnixEmulator.ECONNREFUSED:
                return DarwinSyscall.ECONNREFUSED;
            case UnixEmulator.ELOOP:
                return 62;
            case UnixEmulator.ENAMETOOLONG:
                return 63;
            case UnixEmulator.EHOSTUNREACH:
                return 65;
            case UnixEmulator.ENOTEMPTY:
                return 66;
            case UnixEmulator.ESTALE:
                return 70;
            case UnixEmulator.ENOSYS:
                return DarwinSyscall.ENOSYS;
            case UnixEmulator.EOVERFLOW:
                return 84;
            case UnixEmulator.ENODATA:
                return 96;
            case UnixEmulator.EOWNERDEAD:
                return 105;
            case UnixEmulator.EOPNOTSUPP:
                return DarwinSyscall.EOPNOTSUPP;
            case DarwinSyscall.ENOTSUP: // for which Linux has the number of EOPNOTSUPP
                return DarwinSyscall.ENOTSUP;
            case DarwinSyscall.EBADEXEC: // which Linux has nothing for
                return DarwinSyscall.EBADEXEC;
        }
        if (errno > LAST_COMMON) {
            throw new IllegalArgumentException("No number of Darwin is known for errno=" + errno);
        }
        return errno;
    }

}
