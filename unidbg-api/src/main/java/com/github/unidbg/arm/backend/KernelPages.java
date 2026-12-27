package com.github.unidbg.arm.backend;

import java.nio.ByteBuffer;

/**
 * Pages in the half of the addresses that is the kernel's, where iOS has one for every process to read. The guest of a hardware
 * backend can map nothing there: its loads fault, and the native code answers them from this memory.
 */
final class KernelPages {

    static final KernelPages NONE = new KernelPages(0, 0);

    private final long address;
    private final ByteBuffer memory;

    KernelPages(long address, long size) {
        this.address = address;
        this.memory = ByteBuffer.allocateDirect((int) size);
    }

    static boolean contain(long address) {
        return address < 0;
    }

    /**
     * @return what the native code answers the loads from
     */
    ByteBuffer getMemory() {
        return memory;
    }

    private ByteBuffer getMemory(String what, long address, long size) {
        long offset = address - this.address;
        if (offset < 0 || offset + size > memory.capacity()) {
            throw new MemoryAccessException(what, address, size, null);
        }
        ByteBuffer memory = this.memory.duplicate();
        memory.position((int) offset);
        return memory;
    }

    byte[] read(long address, long size) {
        ByteBuffer memory = getMemory("mem_read", address, size);
        byte[] bytes = new byte[(int) size];
        memory.get(bytes);
        return bytes;
    }

    void write(long address, byte[] bytes) {
        getMemory("mem_write", address, bytes.length).put(bytes);
    }

}
