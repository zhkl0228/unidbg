package com.github.unidbg.ios.mach;

import java.util.Arrays;

/**
 * The port of a piece of memory, which whoever has it can map. libxpc sends data so that is too large for the message itself.
 */
public final class MemoryEntry extends MachPort {

    /** MAP_MEM_NAMED_CREATE: the memory is new, and not that at an address. */
    public static final int NEW_MEMORY = 0x20000;

    private final byte[] content;

    /**
     * @param content what is in the memory now. A mapping is a copy of it: what is written there later stays there.
     */
    public MemoryEntry(byte[] content) {
        super("memory entry of " + content.length + " bytes");
        this.content = content;
    }

    /**
     * @return the memory for a mapping of this size, which may go on up to the end of the last page
     */
    public byte[] getContent(long offset, long size) {
        return Arrays.copyOfRange(content, (int) offset, (int) Math.min(content.length, offset + size));
    }

}
