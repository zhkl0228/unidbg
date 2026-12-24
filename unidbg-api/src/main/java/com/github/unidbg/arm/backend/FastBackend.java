package com.github.unidbg.arm.backend;

import com.github.unidbg.Emulator;
import com.github.unidbg.debugger.BreakPoint;
import com.github.unidbg.debugger.BreakPointCallback;

import java.util.HashMap;
import java.util.Map;

abstract class FastBackend extends AbstractBackend {

    protected final Emulator<?> emulator;

    public FastBackend(Emulator<?> emulator) {
        this.emulator = emulator;
    }

    private static class SoftBreakPoint implements BreakPoint {
        final long address;
        final byte[] backup;
        final byte[] code;
        final BreakPointCallback callback;
        final boolean thumb;
        final boolean kept;
        /**
         * The breakpoint is in memory, which it is not while {@link #liftBreakPoint(long)} has it lifted.
         */
        boolean armed = true;
        boolean temporary;
        SoftBreakPoint(long address, byte[] backup, byte[] code, BreakPointCallback callback, boolean thumb, boolean kept) {
            this.address = address;
            this.backup = backup;
            this.code = code;
            this.callback = callback;
            this.thumb = thumb;
            this.kept = kept;
        }
        @Override
        public void setTemporary(boolean temporary) {
            this.temporary = temporary;
        }
        @Override
        public boolean isTemporary() {
            return temporary || !kept;
        }
        @Override
        public BreakPointCallback getCallback() {
            return callback;
        }
        @Override
        public boolean isThumb() {
            return thumb;
        }
    }

    private final Map<Long, SoftBreakPoint> softBreakpointMap = new HashMap<>();

    /**
     * Replaces a breakpoint already at the address, as unicorn does. Added from the hooks of a hit at the address, while
     * the instruction under the breakpoint is lifted, the trap goes in after that instruction ran, as
     * {@link #rearmBreakPoint()} puts it back: written now, it would be the instruction to run, and hit again.
     */
    @Override
    public BreakPoint addBreakPoint(long address, BreakPointCallback callback, boolean thumb) {
        removeBreakPoint(address);
        byte[] code = addSoftBreakPoint(address, thumb);
        byte[] backup = mem_read(address, code.length);
        SoftBreakPoint breakPoint = new SoftBreakPoint(address, backup, code, callback, thumb, keepsBreakPoints());
        softBreakpointMap.put(address, breakPoint);
        if (lifted != null && lifted.address == address) {
            breakPoint.armed = false;
            lifted = breakPoint;
        } else {
            writeMemory(address, code);
        }
        return breakPoint;
    }

    /**
     * The breakpoint instruction to write at the address, a BRK or a BKPT: its immediate means nothing, as a hit is
     * found by its address.
     */
    protected abstract byte[] addSoftBreakPoint(long address, boolean thumb);

    /**
     * Writes from Java go under the soft breakpoints, as on unicorn, where no breakpoint is in memory: the breakpoints
     * stay, and the code they replaced becomes the code written.
     */
    @Override
    public final void mem_write(long address, byte[] bytes) throws BackendException {
        byte[] data = softBreakpointMap.isEmpty() ? bytes : bytes.clone();
        for (SoftBreakPoint breakPoint : softBreakpointMap.values()) {
            if (breakPoint.armed) {
                copyOverlap(breakPoint.address, breakPoint.code, address, data);
            }
        }
        writeMemory(address, data);
        for (SoftBreakPoint breakPoint : softBreakpointMap.values()) {
            copyOverlap(address, bytes, breakPoint.address, breakPoint.backup);
        }
    }

    /**
     * Writes the bytes to memory as they are, over any soft breakpoint there. Code written over code that ran runs as
     * written, as {@link Backend#mem_write(long, byte[])} says: the backend drops what it translated or cached of it.
     */
    protected abstract void writeMemory(long address, byte[] bytes) throws BackendException;

    /**
     * Copies the bytes at the address from to the bytes at the address to, where the two ranges overlap.
     */
    private static void copyOverlap(long from, byte[] src, long to, byte[] dest) {
        long begin = Math.max(from, to);
        long end = Math.min(from + src.length, to + dest.length);
        if (begin < end) {
            System.arraycopy(src, (int) (begin - from), dest, (int) (begin - to), (int) (end - begin));
        }
    }

    /**
     * Puts the code the soft breakpoints replaced back into bytes read from memory at the address: reads from Java see
     * the code, as on unicorn, and only the guest runs into the breakpoints.
     */
    protected final byte[] hideBreakPoints(long address, byte[] data) {
        for (SoftBreakPoint breakPoint : softBreakpointMap.values()) {
            copyOverlap(breakPoint.address, breakPoint.backup, address, data);
        }
        return data;
    }

    /**
     * As {@link #hideBreakPoints(long, byte[])}, for the value of size bytes read at the address, little-endian.
     */
    protected final long hideBreakPoints(long address, int size, long value) {
        for (SoftBreakPoint breakPoint : softBreakpointMap.values()) {
            for (int i = 0; i < breakPoint.backup.length; i++) {
                long offset = breakPoint.address + i - address;
                if (offset >= 0 && offset < size) {
                    int shift = (int) offset * 8;
                    value = (value & ~(0xffL << shift)) | ((breakPoint.backup[i] & 0xffL) << shift);
                }
            }
        }
        return value;
    }

    /**
     * Whether the backend runs the instruction under a soft breakpoint and keeps the breakpoint, as unicorn does: see
     * {@link #liftBreakPoint(long)}. Otherwise every soft breakpoint is temporary, removed by its hit.
     */
    protected boolean keepsBreakPoints() {
        return false;
    }

    /**
     * The guest changed the code at the address by its own stores, see {@link #removeJitCodeCache(long, long)}: a
     * backend that translates code, or runs it on a CPU that caches it, drops what it had of it. Code written from Java
     * needs none of this, see {@link #writeMemory(long, byte[])}.
     */
    protected void invalidateCode(long address, int size) {
    }

    @Override
    public void removeJitCodeCache(long begin, long end) throws BackendException {
        invalidateCode(begin, Math.toIntExact(end - begin));
    }

    private SoftBreakPoint lifted;

    /**
     * A breakpoint trap at the address, before the hooks see it: puts back the instruction a soft breakpoint there
     * replaced, for the hooks to see and the backend to run next. The backend then calls {@link #rearmBreakPoint()}
     * after that instruction. False for no soft breakpoint there, a breakpoint instruction of the guest's own.
     */
    protected final boolean liftBreakPoint(long address) {
        SoftBreakPoint breakPoint = softBreakpointMap.get(address);
        if (breakPoint == null) {
            return false;
        }
        writeMemory(address, breakPoint.backup);
        breakPoint.armed = false;
        lifted = breakPoint;
        return true;
    }

    /**
     * Whether a soft breakpoint is in memory at the address: the instruction there traps.
     */
    protected final boolean isArmedBreakPoint(long address) {
        SoftBreakPoint breakPoint = softBreakpointMap.get(address);
        return breakPoint != null && breakPoint.armed;
    }

    /**
     * After the instruction under the breakpoint {@link #liftBreakPoint(long)} lifted ran: puts the breakpoint back,
     * unless the hooks removed it, or the one they added at its address in its place.
     */
    protected final void rearmBreakPoint() {
        SoftBreakPoint breakPoint = lifted;
        lifted = null;
        if (softBreakpointMap.get(breakPoint.address) == breakPoint) {
            writeMemory(breakPoint.address, breakPoint.code);
            breakPoint.armed = true;
        }
    }

    /**
     * Puts the breakpoint {@link #liftBreakPoint(long)} lifted back, for the runs started before the instruction under
     * it ran to hit it, as on unicorn.
     *
     * @return what lifts it again after them, for that instruction to run.
     */
    protected final Runnable suspendLift() {
        SoftBreakPoint breakPoint = lifted;
        if (breakPoint == null) {
            return () -> {
            };
        }
        rearmBreakPoint();
        return () -> {
            if (!liftBreakPoint(breakPoint.address)) { // Removed meanwhile, which rearmBreakPoint finds
                lifted = breakPoint;
            }
        };
    }

    @Override
    public boolean removeBreakPoint(long address) {
        address &= (~1);

        SoftBreakPoint breakPoint = softBreakpointMap.remove(address);
        if (breakPoint == null) {
            return false;
        }
        writeMemory(address, breakPoint.backup);
        return true;
    }

    @Override
    public void setSingleStep(int singleStep) {
    }

    @Override
    public void setFastDebug(boolean fastDebug) {
    }

}
