package com.github.unidbg.unix.syscall;

import com.github.unidbg.Emulator;

/**
 * A system call that takes the same arguments on arm and on arm64.
 */
@FunctionalInterface
public interface Syscall {

    /**
     * @return the result or the negative errno
     */
    long call(Emulator<?> emulator, Arguments arguments);

}
