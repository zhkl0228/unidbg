package net.fornwall.jelf;

import java.io.IOException;
import java.util.function.Predicate;

public interface HashTable {

    /**
     * @param filter tells of a symbol with the name whether it is the one, there may be more of them
     * @return null when there is none
     */
    ElfSymbol getSymbol(ElfSymbolStructure symbolStructure, String symbolName, Predicate<ElfSymbol> filter) throws IOException;

    ElfSymbol findSymbolByAddress(ElfSymbolStructure symbolStructure, long soaddr) throws IOException;

    int getNumBuckets();

}
