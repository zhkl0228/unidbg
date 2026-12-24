package com.github.unidbg.arm.backend;

import com.github.unidbg.Emulator;
import com.github.unidbg.debugger.BreakPoint;
import com.github.unidbg.debugger.BreakPointCallback;

import java.util.HashMap;
import java.util.Iterator;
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

    private int svcNumber = 1;
    private final Map<Integer, SoftBreakPoint> softBreakpointMap = new HashMap<>();

    @Override
    public BreakPoint addBreakPoint(long address, BreakPointCallback callback, boolean thumb) {
        removeBreakPoint(address); // Adding again replaces the breakpoint there
        int svcNumber = ++this.svcNumber; // begin with 2
        byte[] code = addSoftBreakPoint(address, svcNumber, thumb);
        byte[] backup = mem_read(address, code.length);
        writeCode(address, code);
        SoftBreakPoint breakPoint = new SoftBreakPoint(address, backup, code, callback, thumb, keepsBreakPoints());
        softBreakpointMap.put(svcNumber, breakPoint);
        return breakPoint;
    }

    protected abstract byte[] addSoftBreakPoint(long address, int svcNumber, boolean thumb);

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
     * Writes the bytes to memory as they are, over any soft breakpoint there.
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
     * The code at the address changed: a backend that translates code drops what it translated from it.
     */
    protected void invalidateCode(long address, int size) {
    }

    @Override
    public void removeJitCodeCache(long begin, long end) throws BackendException {
        invalidateCode(begin, Math.toIntExact(end - begin));
    }

    private void writeCode(long address, byte[] code) {
        writeMemory(address, code);
        invalidateCode(address, code.length);
    }

    private SoftBreakPoint lifted;

    /**
     * A breakpoint trap at the address, before the hooks see it: puts back the instruction a soft breakpoint there
     * replaced, for the hooks to see and the backend to run next. The backend then calls {@link #rearmBreakPoint()}
     * after that instruction. False for no soft breakpoint there, a breakpoint instruction of the guest's own.
     */
    protected final boolean liftBreakPoint(long address) {
        for (SoftBreakPoint breakPoint : softBreakpointMap.values()) {
            if (breakPoint.address == address) {
                writeCode(address, breakPoint.backup);
                breakPoint.armed = false;
                lifted = breakPoint;
                return true;
            }
        }
        return false;
    }

    /**
     * After the instruction under the breakpoint {@link #liftBreakPoint(long)} lifted ran: puts the breakpoint back,
     * unless the hooks removed it.
     */
    protected final void rearmBreakPoint() {
        SoftBreakPoint breakPoint = lifted;
        lifted = null;
        if (softBreakpointMap.containsValue(breakPoint)) {
            writeCode(breakPoint.address, breakPoint.code);
            breakPoint.armed = true;
        }
    }

    @Override
    public boolean removeBreakPoint(long address) {
        address &= (~1);

        for (Iterator<Map.Entry<Integer, SoftBreakPoint>> iterator = softBreakpointMap.entrySet().iterator(); iterator.hasNext(); ) {
            Map.Entry<Integer, SoftBreakPoint> entry = iterator.next();
            SoftBreakPoint breakPoint = entry.getValue();
            if (address == breakPoint.address) {
                writeCode(address, breakPoint.backup);
                iterator.remove();
                return true;
            }
        }
        return false;
    }

    @Override
    public void setSingleStep(int singleStep) {
    }

    @Override
    public void setFastDebug(boolean fastDebug) {
    }

}
