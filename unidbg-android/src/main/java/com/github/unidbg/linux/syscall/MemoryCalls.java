package com.github.unidbg.linux.syscall;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.MappedMemory;
import com.github.unidbg.unix.SharedMappings;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.Syscall;
import com.sun.jna.Pointer;
import unicorn.UnicornConst;

import java.util.Arrays;
import java.util.Map;

/**
 * What a process does with its memory, other than to map it. All of it is there and stays there.
 */
public final class MemoryCalls {

    private static final int MS_ASYNC = 1;
    private static final int MS_INVALIDATE = 2;
    private static final int MS_SYNC = 4;

    private static final int MCL_CURRENT = 1;
    private static final int MCL_FUTURE = 2;
    private static final int MCL_ONFAULT = 4;

    private static final int MEMBARRIER_CMD_QUERY = 0;
    private static final int MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_RSEQ = 1 << 8;

    private MemoryCalls() {
    }

    public static void addTo(Map<String, Syscall> calls, SharedMappings sharedMappings) {
        calls.put("msync", (emulator, arguments) -> writeToFiles(emulator, arguments, sharedMappings));
        calls.put("mincore", MemoryCalls::getResidentPages);
        calls.put("mlock", MemoryCalls::lock);
        calls.put("mlock2", MemoryCalls::lock);
        calls.put("munlock", MemoryCalls::lock);
        calls.put("mlockall", (emulator, arguments) -> lockAll(arguments.getInt(0)));
        calls.put("munlockall", (emulator, arguments) -> 0);
        calls.put("membarrier", (emulator, arguments) -> synchronize(arguments.getInt(0)));
        calls.put("process_vm_readv", (emulator, arguments) -> copy(emulator, arguments, UnicornConst.UC_PROT_READ));
        calls.put("process_vm_writev", (emulator, arguments) -> copy(emulator, arguments, UnicornConst.UC_PROT_WRITE));
    }

    private static int writeToFiles(Emulator<?> emulator, Arguments arguments, SharedMappings sharedMappings) {
        long address = arguments.getLong(0);
        long size = ARM.alignSize(arguments.getLong(1), emulator.getPageSize());
        int flags = arguments.getInt(2);
        if (address % emulator.getPageSize() != 0 || (flags & ~(MS_ASYNC | MS_INVALIDATE | MS_SYNC)) != 0 || (flags & MS_ASYNC) != 0 && (flags & MS_SYNC) != 0) {
            return -UnixEmulator.EINVAL;
        }
        sharedMappings.writeToFile(address, address + size);
        return arguments.getLong(1) == 0 || MappedMemory.isMapped(emulator, address, size) ? 0 : -UnixEmulator.ENOMEM;
    }

    private static int getResidentPages(Emulator<?> emulator, Arguments arguments) {
        long address = arguments.getLong(0);
        int pageSize = emulator.getPageSize();
        if (address % pageSize != 0) {
            return -UnixEmulator.EINVAL;
        }
        long size = (arguments.getLong(1) + pageSize - 1) & -pageSize;
        if (!MappedMemory.isMapped(emulator, address, size)) {
            return -UnixEmulator.ENOMEM;
        }
        byte[] pages = new byte[(int) (size / pageSize)];
        Arrays.fill(pages, (byte) 1);
        arguments.getPointer(2).write(0, pages, 0, pages.length);
        return 0;
    }

    private static int lock(Emulator<?> emulator, Arguments arguments) {
        return MappedMemory.isMapped(emulator, arguments.getLong(0), arguments.getLong(1)) ? 0 : -UnixEmulator.ENOMEM;
    }

    private static int lockAll(int flags) {
        return flags == 0 || (flags & ~(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT)) != 0 || flags == MCL_ONFAULT ? -UnixEmulator.EINVAL : 0;
    }

    /**
     * Only one thread runs at a time, which sees what the others did.
     */
    private static int synchronize(int command) {
        int all = (MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_RSEQ << 1) - 1;
        if (command == MEMBARRIER_CMD_QUERY) {
            return all;
        }
        return Integer.bitCount(command) == 1 && (command & all) != 0 ? 0 : -UnixEmulator.EINVAL;
    }

    /**
     * Copies between the memory of this process, and memory of another one that can only be itself.
     *
     * @param prot what the other memory must allow
     * @return how much there was up to the first address without memory
     */
    private static long copy(Emulator<?> emulator, Arguments arguments, int prot) {
        if (arguments.getLong(5) != 0) { // flags
            return -UnixEmulator.EINVAL;
        }
        if (arguments.getInt(0) != emulator.getPid()) {
            return -UnixEmulator.ESRCH;
        }
        int localCount = arguments.getInt(2);
        int remoteCount = arguments.getInt(4);
        Pointer local = arguments.getArray(1, localCount);
        Pointer remote = arguments.getArray(3, remoteCount);
        long total = 0;
        int index = 0;
        long done = 0; // of the local buffer at the index
        for (int i = 0; i < remoteCount; i++) {
            long address = getWord(emulator, remote, i * 2);
            long size = getWord(emulator, remote, i * 2 + 1);
            long readable = MappedMemory.getLength(emulator, address, size, prot);
            for (long offset = 0; offset < readable && index < localCount; ) {
                long buffer = getWord(emulator, local, index * 2);
                long length = Math.min(getWord(emulator, local, index * 2 + 1) - done, readable - offset);
                if (length == 0) {
                    index++;
                    done = 0;
                    continue;
                }
                boolean reads = prot == UnicornConst.UC_PROT_READ;
                long from = reads ? address + offset : buffer + done;
                long to = reads ? buffer + done : address + offset;
                byte[] data = emulator.getBackend().mem_read(from, length);
                Pointer target = UnidbgPointer.pointer(emulator, to);
                target.write(0, data, 0, data.length);
                offset += length;
                done += length;
                total += length;
            }
            if (readable < size && index < localCount) {
                return total == 0 ? -UnixEmulator.EFAULT : total;
            }
        }
        return total;
    }

    private static long getWord(Emulator<?> emulator, Pointer pointer, int index) {
        return emulator.is64Bit() ? pointer.getLong(index * 8L) : pointer.getInt(index * 4L) & 0xffffffffL;
    }

}
