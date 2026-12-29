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
     * Null for anonymous memory, and when it is not known.
     */
    public final MappedFile file;
    /**
     * Where it starts in the file, 0 for anonymous memory.
     */
    public final long offset;
    /**
     * Whether it was mapped with MAP_SHARED.
     */
    public final boolean shared;
    /**
     * What the guest calls this anonymous memory, null when it has no name.
     */
    public final String name;
    /**
     * Whether this is private memory that was writable at some time. The kernel has counted it as used then (VM_ACCOUNT), and
     * does not join it with what it has not counted, also when the permissions are the same again.
     */
    public final boolean charged;

    /**
     * Anonymous memory.
     */
    public MemoryMap(long base, long size, int prot) {
        this(base, size, prot, true);
    }

    public MemoryMap(long base, long size, int prot, boolean anonymous) {
        this(base, size, prot, anonymous, false, null, 0, false, null, false);
    }

    private MemoryMap(long base, long size, int prot, boolean anonymous, boolean reserved, MappedFile file, long offset, boolean shared, String name, boolean charged) {
        this.base = base;
        this.size = size;
        this.prot = prot;
        this.anonymous = anonymous;
        this.reserved = reserved;
        this.file = file;
        this.offset = offset;
        this.shared = shared;
        this.name = name;
        this.charged = charged || !shared && isWritable();
    }

    public static MemoryMap ofFile(long base, long size, int prot, MappedFile file, long offset, boolean shared) {
        return new MemoryMap(base, size, prot, false, false, file, offset, shared, null, false);
    }

    /**
     * Anonymous memory of PROT_NONE, which programs map to have the addresses, gigabytes at once, and to map the memory
     * there later, or to make it accessible with mprotect: until then there is nothing to keep for it.
     */
    public static MemoryMap reserve(long base, long size) {
        return new MemoryMap(base, size, UnicornConst.UC_PROT_NONE, true, true, null, 0, false, null, false);
    }

    /**
     * @return a part of this mapping, which was split.
     */
    public MemoryMap part(long base, long size, int prot) {
        return new MemoryMap(base, size, prot, anonymous, reserved && prot == UnicornConst.UC_PROT_NONE, file, file == null ? 0 : offset + (base - this.base), shared, name, charged);
    }

    /**
     * @return this mapping at another place
     */
    public MemoryMap move(long base, long size) {
        return new MemoryMap(base, size, prot, anonymous, reserved, file, offset, shared, name, charged);
    }

    /**
     * @param name null to take it away
     */
    public MemoryMap named(String name) {
        return new MemoryMap(base, size, prot, anonymous, reserved, file, offset, shared, name, charged);
    }

    public boolean isWritable() {
        return (prot & UnicornConst.UC_PROT_WRITE) != 0;
    }

    /**
     * @return whether the memory is that of a file, which all processes have that map it
     */
    public boolean hasFileMemory() {
        return shared && file != null && file.isInMemory();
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
                (file == null ? "" : ", file='" + file.getPath() + "', offset=0x" + Long.toHexString(offset) + ", shared=" + shared) +
                (name == null ? "" : ", name='" + name + '\'') +
                '}';
    }
}
