package com.github.unidbg.ios.file;

import com.github.unidbg.unix.file.PipeQueue;

/**
 * The bytes on their way through a pipe.
 */
public final class PipeBuffer extends PipeQueue {

    private static final int SIZE = 0x10000;
    private static final int FIRST_SIZE = 0x4000; // of the buffer, until a write needs more
    private static final int SIZE_WITH_NAME = 0x2000; // the kernel has two sockets for one that mkfifo makes

    static PipeBuffer create() {
        return new PipeBuffer(FIRST_SIZE, SIZE);
    }

    public static PipeBuffer createNamed() {
        return new PipeBuffer(SIZE_WITH_NAME, SIZE_WITH_NAME);
    }

    private final int firstSize;
    private final int size;
    private boolean expanded;

    private PipeBuffer(int firstSize, int size) {
        this.firstSize = firstSize;
        this.size = size;
    }

    /**
     * @return how much fits in as it is now
     */
    int getCapacity() {
        return expanded ? size : firstSize;
    }

    /**
     * @return how much a write can add, for which the buffer grows
     */
    int getSpace() {
        return size - available();
    }

    void write(byte[] data, int length) {
        expanded |= available() + data.length > firstSize;
        add(data, 0, length);
    }

    /**
     * When nobody has it open any more: what was not read is gone, one with a name begins anew.
     */
    void reset() {
        clear();
        expanded = false;
    }

}
