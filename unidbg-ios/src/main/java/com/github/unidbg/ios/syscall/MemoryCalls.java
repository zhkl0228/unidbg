package com.github.unidbg.ios.syscall;

import com.github.unidbg.Emulator;
import com.github.unidbg.unix.MappedMemory;
import com.github.unidbg.unix.SharedMappings;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.Syscall;

import java.util.Map;

/**
 * What the guest asks or says about its memory. None of that changes the memory here, which is always there.
 */
public final class MemoryCalls {

    private static final int MADV_PAGEOUT = 10; // the last one
    private static final int VM_INHERIT_NONE = 2; // the last one that minherit takes

    private static final int MS_ASYNC = 0x1;
    private static final int MS_SYNC = 0x10;

    private static final byte RESIDENT = 7; // MINCORE_INCORE, MINCORE_REFERENCED and MINCORE_MODIFIED

    private MemoryCalls() {
    }

    public static void addTo(Map<String, Syscall> calls, SharedMappings sharedMappings) {
        calls.put("madvise", MemoryCalls::advise);
        Syscall msync = (emulator, arguments) -> synchronize(emulator, arguments, sharedMappings);
        calls.put("msync", msync);
        calls.put("msync_nocancel", msync);
        calls.put("mincore", MemoryCalls::getResidentPages);
        calls.put("mlock", MemoryCalls::lock);
        calls.put("munlock", MemoryCalls::lock);
        calls.put("minherit", (emulator, arguments) -> {
            int inherit = arguments.getInt(2);
            return inherit < 0 || inherit > VM_INHERIT_NONE ? -UnixEmulator.EINVAL : 0;
        });
    }

    /**
     * Whether there is memory at all of the pages of a range.
     */
    private static boolean isMapped(Emulator<?> emulator, long address, long size) {
        int offset = (int) (address % emulator.getPageSize());
        return MappedMemory.isMapped(emulator, address - offset, size + offset);
    }

    private static int advise(Emulator<?> emulator, Arguments arguments) {
        int advice = arguments.getInt(2);
        boolean valid = advice >= 0 && advice <= MADV_PAGEOUT && isMapped(emulator, arguments.getLong(0), arguments.getLong(1));
        return valid ? 0 : -UnixEmulator.EINVAL;
    }

    private static int synchronize(Emulator<?> emulator, Arguments arguments, SharedMappings sharedMappings) {
        long address = arguments.getLong(0);
        long size = arguments.getLong(1);
        boolean both = (arguments.getInt(2) & (MS_ASYNC | MS_SYNC)) == (MS_ASYNC | MS_SYNC);
        if (address % emulator.getPageSize() != 0 || size == 0 || both) {
            return -UnixEmulator.EINVAL;
        }
        sharedMappings.writeToFile(address, address + size);
        return isMapped(emulator, address, size) ? 0 : -UnixEmulator.ENOMEM;
    }

    /**
     * Unlike Linux this tells of a page without memory too.
     */
    private static int getResidentPages(Emulator<?> emulator, Arguments arguments) {
        int pageSize = emulator.getPageSize();
        long address = arguments.getLong(0) / pageSize * pageSize;
        long end = arguments.getLong(0) + arguments.getLong(1);
        byte[] pages = new byte[(int) ((end - address + pageSize - 1) / pageSize)];
        for (int i = 0; i < pages.length; i++) {
            pages[i] = MappedMemory.isMapped(emulator, address + (long) i * pageSize, pageSize) ? RESIDENT : 0;
        }
        arguments.getPointer(2).write(0, pages, 0, pages.length);
        return 0;
    }

    private static int lock(Emulator<?> emulator, Arguments arguments) {
        return isMapped(emulator, arguments.getLong(0), arguments.getLong(1)) ? 0 : -UnixEmulator.ENOMEM;
    }

}
