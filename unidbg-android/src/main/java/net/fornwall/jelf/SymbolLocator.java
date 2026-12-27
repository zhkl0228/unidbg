package net.fornwall.jelf;

import java.io.IOException;

public interface SymbolLocator {

    ElfSymbol getELFSymbol(int index) throws IOException;

    ElfSymbol getELFSymbolByName(String name) throws IOException;

    /**
     * What the linker finds. Any symbol of the name has the version when nothing tells of versions.
     *
     * @param version null for the default one
     */
    default ElfSymbol getELFSymbolByName(String name, String version) throws IOException {
        return getELFSymbolByName(name);
    }

    ElfSymbol getELFSymbolByAddr(long addr) throws IOException;

}
