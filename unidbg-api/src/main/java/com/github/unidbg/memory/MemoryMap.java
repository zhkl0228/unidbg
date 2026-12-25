package com.github.unidbg.memory;

import com.github.unidbg.serialize.Serializable;
import unicorn.UnicornConst;

import java.io.DataOutput;
import java.io.IOException;

public class MemoryMap implements Serializable {

    public final long base;
    public final long size;
    public final int prot;
    /**
     * Whether this is private memory of no file, which reads as zero again once it is given back, see madvise. That of a
     * file has the content of the file then.
     */
    public final boolean anonymous;
    /**
     * Whether these are only addresses, without memory in the backend, see {@link #reserve(long, long)}.
     */
    public final boolean reserved;

    /**
     * Anonymous memory.
     */
    public MemoryMap(long base, long size, int prot) {
        this(base, size, prot, true);
    }

    public MemoryMap(long base, long size, int prot, boolean anonymous) {
        this(base, size, prot, anonymous, false);
    }

    private MemoryMap(long base, long size, int prot, boolean anonymous, boolean reserved) {
        this.base = base;
        this.size = size;
        this.prot = prot;
        this.anonymous = anonymous;
        this.reserved = reserved;
    }

    /**
     * Anonymous memory of PROT_NONE, which programs map to have the addresses, gigabytes at once, and to map the memory
     * there later, or to make it accessible with mprotect: until then there is nothing to keep for it.
     */
    public static MemoryMap reserve(long base, long size) {
        return new MemoryMap(base, size, UnicornConst.UC_PROT_NONE, true, true);
    }

    /**
     * @return a part of this mapping, which was split.
     */
    public MemoryMap part(long base, long size, int prot) {
        return new MemoryMap(base, size, prot, anonymous, reserved && prot == UnicornConst.UC_PROT_NONE);
    }

    @Override
    public void serialize(DataOutput out) throws IOException {
        out.writeLong(base);
        out.writeLong(size);
        out.writeInt(prot);
    }

    @Override
    public String toString() {
        return "MemoryMap{" +
                "base=0x" + Long.toHexString(base) +
                ", size=0x" + Long.toHexString(size) +
                ", prot=" + prot +
                ", anonymous=" + anonymous +
                ", reserved=" + reserved +
                '}';
    }
}
