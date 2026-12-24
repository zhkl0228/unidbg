package com.github.unidbg.memory;

import com.github.unidbg.serialize.Serializable;

import java.io.DataOutput;
import java.io.IOException;

public class MemoryMap implements Serializable {

    public final long base;
    public final long size;
    public int prot;
    /**
     * Whether this is private memory of no file, which reads as zero again once it is given back, see madvise. That of a
     * file has the content of the file then.
     */
    public final boolean anonymous;

    /**
     * Anonymous memory.
     */
    public MemoryMap(long base, long size, int prot) {
        this(base, size, prot, true);
    }

    public MemoryMap(long base, long size, int prot, boolean anonymous) {
        this.base = base;
        this.size = size;
        this.prot = prot;
        this.anonymous = anonymous;
    }

    /**
     * @return a part of this mapping, which was split.
     */
    public MemoryMap part(long base, long size, int prot) {
        return new MemoryMap(base, size, prot, anonymous);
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
                '}';
    }
}
