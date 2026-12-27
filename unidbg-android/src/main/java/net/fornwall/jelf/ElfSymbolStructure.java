package net.fornwall.jelf;

import java.io.IOException;

public class ElfSymbolStructure implements SymbolLocator {

    private final ElfParser parser;
    private final long offset;
    private final int entrySize;
    private final MemoizedObject<ElfStringTable> stringTable;
    private final MemoizedObject<HashTable> hashTable;
    private final MemoizedObject<ElfSymbolVersions> versions;

    /**
     * @param versions null when the library has none
     */
    ElfSymbolStructure(final ElfParser parser, long offset, int entrySize, MemoizedObject<ElfStringTable> stringTable, MemoizedObject<HashTable> hashTable, MemoizedObject<ElfSymbolVersions> versions) {
        this.parser = parser;
        this.offset = offset;
        this.entrySize = entrySize;
        this.stringTable = stringTable;
        this.hashTable = hashTable;
        this.versions = versions;
    }

    /** Returns the symbol at the specified index. The ELF symbol at index 0 is the undefined symbol. */
    @Override
    public ElfSymbol getELFSymbol(int index) throws IOException {
        return new ElfSymbol(parser, offset + (long) index * entrySize, -1).setStringTable(stringTable.getValue());
    }

    @Override
    public ElfSymbol getELFSymbolByAddr(long addr) throws IOException {
        if (hashTable == null) {
            throw new UnsupportedOperationException("hashTable is null");
        }
        return this.hashTable.getValue().findSymbolByAddress(this, addr);
    }

    /**
     * @return the default version when there are more of them. One that has no such is found too: the relocations of a
     * library that asks for another version look for the name only
     */
    @Override
    public ElfSymbol getELFSymbolByName(String name) throws IOException {
        if (hashTable == null) {
            return null;
        }
        if (versions == null) {
            return hashTable.getValue().getSymbol(this, name, index -> true);
        }
        ElfSymbolVersions versions = this.versions.getValue();
        int[] other = {0};
        ElfSymbol symbol = hashTable.getValue().getSymbol(this, name, index -> {
            if (versions.isDefault(index)) {
                return true;
            }
            other[0] = index;
            return false;
        });
        return symbol == null && other[0] != 0 ? getELFSymbol(other[0]) : symbol;
    }

    @Override
    public ElfSymbol getELFSymbolByName(String name, String version) throws IOException {
        if (hashTable == null || versions == null) {
            return getELFSymbolByName(name);
        }
        ElfSymbolVersions versions = this.versions.getValue();
        int versionIndex = versions.getIndex(version);
        return hashTable.getValue().getSymbol(this, name, index -> versions.hasIndex(index, versionIndex));
    }

}
