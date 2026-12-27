package com.github.unidbg.ios.kevent;

/**
 * Where the messages go that come with events which have no buffer of their own.
 */
public final class MessageArea {

    private final long address;
    private long size;
    private final boolean stack;

    /**
     * @param stack whether it is filled from its end
     */
    public MessageArea(long address, long size, boolean stack) {
        this.address = address;
        this.size = size;
        this.stack = stack;
    }

    private long start;

    /**
     * @return whether there is still room for so many bytes
     */
    boolean hasRoom(int length) {
        return length <= size;
    }

    /**
     * @return the address of so many bytes, for which there is room
     */
    long take(int length) {
        size -= length;
        if (stack) {
            return address + size;
        }
        start += length;
        return address + start - length;
    }

    /**
     * @return how much is left
     */
    public long getSize() {
        return size;
    }

}
