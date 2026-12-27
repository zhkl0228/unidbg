package com.github.unidbg.file.ios;

import com.github.unidbg.unix.UnixEmulator;

/**
 * What pathconf and fpathconf tell, as an iPhone with iOS 7.1.2 has it.
 */
public enum PathLimits {

    /**
     * A file, a directory or a link of HFS+.
     */
    FILE(32767, -1, -1, 255, 1024, 512, 200112, 200112, -1, 255, 1, 1, 1, 0, 1, 1, 1, 64, 0, 4096, 65536, 4096, 4096, 255, 0, 31, -1),
    DEVICE(32767, 1024, 1024, -1, -1, 512, 200112, -1, 255, -1, -1, -1, 0, 0, 1, 1, 1, -1, 0, 4096, 65536, 4096, 4096, 255, 0, 31, -1),
    /**
     * A pipe or a socket.
     */
    STREAM(-1, -1, -1, -1, -1, 512),
    NONE;

    private final int[] values; // from _PC_LINK_MAX on, which is 1, -1 for what the call fails for

    PathLimits(int... values) {
        this.values = values;
    }

    /**
     * @param name one of the _PC constants
     * @return the value, or a negative errno
     */
    public int get(int name) {
        int value = name < 1 || name > values.length ? -1 : values[name - 1];
        return value == -1 ? -UnixEmulator.EINVAL : value;
    }

}
