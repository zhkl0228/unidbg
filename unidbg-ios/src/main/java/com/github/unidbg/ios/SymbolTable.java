package com.github.unidbg.ios;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * The symbol table of a library, which is read where it is asked for: the libraries of a system have millions of symbols.
 */
final class SymbolTable implements MachO {

    private final ByteBuffer entries;
    private final ByteBuffer strings;
    private final boolean is64Bit;
    private final int entrySize;

    /**
     * @param buffer has the symbols of a library in the dyld shared cache, which can be in another file than the load command that
     *               tells of them
     */
    SymbolTable(io.kaitai.MachO.SymtabCommand command, ByteBuffer buffer, boolean is64Bit) {
        this.is64Bit = is64Bit;
        entrySize = is64Bit ? 16 : 12;
        entries = slice(buffer, command.symOff(), command.nSyms() * entrySize);
        strings = slice(buffer, command.strOff(), command.strSize());
    }

    private static ByteBuffer slice(ByteBuffer buffer, long offset, long size) {
        ByteBuffer part = buffer.duplicate();
        part.limit((int) (offset + size));
        part.position((int) offset);
        return part.slice().order(ByteOrder.LITTLE_ENDIAN);
    }

    int size() {
        return entries.capacity() / entrySize;
    }

    /**
     * @return 0 for a symbol without a name
     */
    int getNameOffset(int index) {
        return entries.getInt(index * entrySize);
    }

    String getName(int index) {
        return getString(getNameOffset(index));
    }

    String getString(int offset) {
        return DyldSharedCache.readString(strings, offset);
    }

    int getType(int index) {
        return entries.get(index * entrySize + 4) & 0xff;
    }

    int getDescription(int index) {
        return entries.getShort(index * entrySize + 6) & 0xffff;
    }

    long getValue(int index) {
        int offset = index * entrySize + 8;
        return is64Bit ? entries.getLong(offset) : entries.getInt(offset) & 0xffffffffL;
    }

    /**
     * @return whether it is in a section, and not one for a debugger
     */
    boolean isInSection(int index) {
        return (getType(index) & (N_TYPE | N_STAB)) == N_SECT;
    }

}
