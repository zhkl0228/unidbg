package com.github.unidbg.ios.mach;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.ios.MachTime;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.pointer.UnidbgPointer;
import unicorn.UnicornConst;

import java.util.concurrent.TimeUnit;

/**
 * Where malloc of macOS enters the memory that it has no use for at the moment, as osfmk/vm/vm_reclaim.c has it: the kernel may take
 * that until malloc cancels the entry, which it does when it needs the memory again. A system with enough memory leaves it there, so
 * the entries only are taken when malloc asks for it, because the ring is full.
 */
final class ReclaimRing implements Mach {

    /** The first system whose ring this is. That of macOS 26 has the numbers at other places. */
    static final int VERSION = 27;
    /** What a kernel answers that has it turned off, err_vm_reclaim(2): malloc goes on without the ring. */
    static final int VM_RECLAIM_NOT_SUPPORTED = 0x20004002;

    // struct mach_vm_reclaim_ring_s: how many entries ever were taken, are being taken, and ever were entered
    private static final int LENGTH = 0x10, HEAD = 0x58, BUSY = 0x60, TAIL = 0x68, ENTRIES = 0x80;
    // struct mach_vm_reclaim_entry_s: address, size, what is to be done with it
    private static final int ENTRY_SIZE = 0x10;
    private static final int VM_RECLAIM_FREE = 1, VM_RECLAIM_DEALLOCATE = 2;

    /** How long it takes until malloc tells the kernel the next time how much there is. */
    private static final long SAMPLING_PERIOD = TimeUnit.SECONDS.toNanos(10);

    private final Emulator<?> emulator;
    private UnidbgPointer ring;

    ReclaimRing(Emulator<?> emulator) {
        this.emulator = emulator;
    }

    void inherit(ReclaimRing parent) {
        ring = parent.ring;
    }

    static long getNextSample() {
        return MachTime.toTicks(System.nanoTime() + SAMPLING_PERIOD);
    }

    /**
     * @param capacity the most entries that it is going to have
     * @return its address
     */
    long allocate(int capacity) {
        ring = emulator.getMemory().mmap(ENTRIES + capacity * ENTRY_SIZE, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
        return ring.peer;
    }

    /**
     * Takes the memory of the entries that were made first.
     *
     * @return how many bytes that is
     */
    long flush(long count) {
        Memory memory = emulator.getMemory();
        int length = ring.getInt(LENGTH);
        long head = ring.getLong(HEAD);
        long end = Math.min(head + count, ring.getLong(TAIL));
        long bytes = 0;
        for (; head < end; head++) {
            UnidbgPointer entry = ring.share(ENTRIES + head % length * ENTRY_SIZE, ENTRY_SIZE);
            long address = entry.getLong(0);
            int size = entry.getInt(8);
            if (address == 0 || size == 0) { // cancelled
                continue;
            }
            int action = entry.getByte(12);
            switch (action) {
                case VM_RECLAIM_FREE: // it may keep its content
                    break;
                case VM_RECLAIM_DEALLOCATE:
                    memory.munmap(address, (int) ARM.alignSize(size, emulator.getPageSize()));
                    break;
                default:
                    throw new UnsupportedOperationException("reclaim address=0x" + Long.toHexString(address) + ", size=0x" + Integer.toHexString(size) + ", action=" + action);
            }
            bytes += size;
        }
        ring.setLong(BUSY, head);
        ring.setLong(HEAD, head);
        return bytes;
    }

    /**
     * Takes everything, as the entries have other places in a ring of another size.
     */
    long resize() {
        return flush(Integer.MAX_VALUE);
    }

}
