package com.github.unidbg.file.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.ios.struct.kernel.StatFS;
import com.github.unidbg.unix.UnixEmulator;

/**
 * What a descriptor can be for that is no file: a socket, a pipe, a kqueue or a semaphore. The calls for the attributes of
 * a file fail with {@code EINVAL}, and the commands of {@code fcntl} for files with {@code EBADF}.
 */
public abstract class NamelessFileIO extends BaseDarwinFileIO {

    protected NamelessFileIO(int oflags) {
        super(oflags);
    }

    @Override
    public DarwinInode getInode(Emulator<?> emulator) {
        return null;
    }

    @Override
    public PathLimits getPathLimits() {
        return PathLimits.NONE;
    }

    @Override
    public int fstatfs(StatFS statFS) {
        return -UnixEmulator.EINVAL;
    }

}
