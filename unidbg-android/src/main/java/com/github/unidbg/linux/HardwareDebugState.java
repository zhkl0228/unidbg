package com.github.unidbg.linux;

import com.github.unidbg.unix.DebugRegisters;
import com.github.unidbg.unix.UnixEmulator;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * struct user_hwdebug_state, by which ptrace reads and writes the hardware breakpoints or the watchpoints of a thread. See
 * arch/arm64/kernel/ptrace.c of Linux.
 */
final class HardwareDebugState {

    private static final int ARCHITECTURE = 6; // ARMv8.0
    private static final int BREAKPOINTS = 6, WATCHPOINTS = 4; // that most CPUs have
    private static final int REGISTERS_OFFSET = 8;
    static final int SIZE = REGISTERS_OFFSET + DebugRegisters.COUNT * 16;

    private static final long USER_END = 1L << 39;
    private static final int BREAKPOINT_BYTES = 0xf; // the instruction

    private final long[] addresses;
    private final long[] controls;
    private final int count;
    private final boolean watches;

    HardwareDebugState(DebugRegisters registers, boolean watches) {
        this.watches = watches;
        this.addresses = watches ? registers.watchpointAddresses : registers.breakpointAddresses;
        this.controls = watches ? registers.watchpointControls : registers.breakpointControls;
        this.count = watches ? WATCHPOINTS : BREAKPOINTS;
    }

    byte[] read() {
        ByteBuffer state = ByteBuffer.allocate(SIZE).order(ByteOrder.LITTLE_ENDIAN);
        state.putInt(ARCHITECTURE << 8 | count).putInt(0);
        for (int i = 0; i < DebugRegisters.COUNT; i++) {
            state.putLong(addresses[i]).putLong(controls[i]);
        }
        return state.array();
    }

    /**
     * @return 0 or the negative errno
     */
    int write(byte[] data) {
        ByteBuffer state = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0, offset = REGISTERS_OFFSET; offset < data.length; i++, offset += 16) {
            if (i == count) {
                return -UnixEmulator.ENOSPC;
            }
            int error = write(i, state.getLong(offset), state.getInt(offset + 8));
            if (error != 0) {
                return error;
            }
        }
        return 0;
    }

    /**
     * The kernel aligns the address, and moves the bytes that count behind it.
     */
    private int write(int index, long address, int control) {
        int access = control & (DebugRegisters.LOAD | DebugRegisters.STORE);
        int bytes = control >> DebugRegisters.BYTES_SHIFT & DebugRegisters.BYTES_MASK;
        int enabled = control & DebugRegisters.ENABLED;
        if (enabled == 0) { // whatever else it has
            access = watches ? DebugRegisters.LOAD | DebugRegisters.STORE : 0;
            bytes = BREAKPOINT_BYTES;
        }
        int size = Integer.bitCount(bytes), first = Integer.numberOfTrailingZeros(bytes);
        if (bytes == 0 || bytes >> first != (1 << size) - 1 || watches == (access == 0) || address < 0 || address >= USER_END) {
            return -UnixEmulator.EINVAL;
        }
        if (watches) {
            address += first;
        } else {
            size = Integer.BYTES;
        }
        int offset = (int) (address & (watches ? 7 : 3));
        addresses[index] = address - offset;
        controls[index] = (long) ((1 << size) - 1 << offset & DebugRegisters.BYTES_MASK) << DebugRegisters.BYTES_SHIFT | access | DebugRegisters.USER | enabled;
        return 0;
    }

}
