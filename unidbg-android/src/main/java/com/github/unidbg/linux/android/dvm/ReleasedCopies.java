package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.memory.MemoryBlock;

import java.util.ArrayDeque;
import java.util.Deque;

/**
 * The copies that functions like ReleaseByteArrayElements gave back last. Their memory stays for a while with what was in
 * it, as that of the heap does on a device: there are libraries that use such a pointer after the release.
 */
final class ReleasedCopies {

    private static final int MAX_COUNT = 16;
    private static final long MAX_SIZE = 0x100000;

    private final Deque<MemoryBlock> blocks = new ArrayDeque<>();
    private long size;

    void add(MemoryBlock block) {
        blocks.add(block);
        size += block.getPointer().getSize();
        while (blocks.size() > 1 && (blocks.size() > MAX_COUNT || size > MAX_SIZE)) {
            MemoryBlock oldest = blocks.remove();
            size -= oldest.getPointer().getSize();
            oldest.free();
        }
    }

}
