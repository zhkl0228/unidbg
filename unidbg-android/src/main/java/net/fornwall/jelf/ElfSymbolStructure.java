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
        return new ElfSymbol(parser, offset + (long) index * entrySize, -1).setStringTable(stringTable.getValue()).setVersions(versions, index);
    }

    @Override
    public ElfSymbol getELFSymbolByAddr(long addr) throws IOException {
        if (hashTable == null) {
            throw new UnsupportedOperationException("hashTable is null");
        }
        return this.hashTable.getValue().findSymbolByAddress(this, addr);
    }

    /**
     * @return the default version when there are more of them. One that has no such is found too, which the linker does not do
     */
    @Override
    public ElfSymbol getELFSymbolByName(String name) throws IOException {
        if (hashTable == null) {
            return null;
        }
        ElfSymbol symbol = versions == null ? null : getELFSymbolByName(name, null);
        return symbol == null ? hashTable.getValue().getSymbol(this, name, any -> true) : symbol;
    }

    @Override
    public ElfSymbol getELFSymbolByName(String name, String version) throws IOException {
        if (hashTable == null || versions == null) {
            return getELFSymbolByName(name);
        }
        ElfSymbolVersions versions = this.versions.getValue();
        int versionIndex = version == null ? 0 : versions.getIndex(version);
        return hashTable.getValue().getSymbol(this, name, symbol -> !symbol.isUndef() &&
                (version == null ? versions.isDefault(symbol.getIndex()) : versions.hasIndex(symbol.getIndex(), versionIndex)));
    }

}
