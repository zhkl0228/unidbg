package com.github.unidbg.unix;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.memory.MemoryMap;

/**
 * What there is of the memory that the guest names in a system call.
 */
public final class MappedMemory {

    private MappedMemory() {
    }

    /**
     * @param prot the permissions that the memory must have, 0 for any
     * @return how many of the bytes from the address on are mapped, up to the first that is not
     */
    public static long getLength(Emulator<?> emulator, long address, long size, int prot) {
        long pageSize = emulator.getPageSize();
        long end = address + size;
        long position = address;
        while (position < end) {
            MemoryMap map = find(emulator, position);
            if (map != null && (map.prot & prot) == prot) {
                position = map.base + map.size;
            } else if (map == null && isMapped(emulator, position)) {
                position = (position / pageSize + 1) * pageSize;
            } else {
                break;
            }
        }
        return Math.min(position, end) - address;
    }

    public static boolean isMapped(Emulator<?> emulator, long address, long size) {
        return getLength(emulator, address, size, 0) == size;
    }

    /**
     * @return null when nothing is mapped there, or it is the stack or the heap of brk
     */
    public static MemoryMap find(Emulator<?> emulator, long address) {
        for (MemoryMap map : emulator.getMemory().getMemoryMap()) {
            if (address >= map.base && address < map.base + map.size) {
                return map;
            }
        }
        return null;
    }

    /**
     * The stack and the heap of brk are not among the mappings.
     */
    private static boolean isMapped(Emulator<?> emulator, long address) {
        try {
            emulator.getBackend().mem_read_value(address, 1);
            return true;
        } catch (BackendException e) {
            return false;
        }
    }

}
