package com.github.unidbg.ios;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.Symbol;
import com.github.unidbg.Utils;
import com.github.zhkl0228.demumble.DemanglerFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The symbols of a library by name.
 */
final class ModuleSymbols implements MachO {

    private final MachOModule module;
    private final Logger log;
    private final Map<String, Symbol> symbols = new HashMap<>();
    private final Map<String, MachOSymbol> others = new HashMap<>();
    private final Map<String, ExportSymbol> exports = new HashMap<>();

    /**
     * @param exportsTrie whether the load command of the exports is one of its own, which a library has with chained fixups
     */
    ModuleSymbols(MachOModule module, Logger log, ByteBuffer exportNodes, SymbolTable table, boolean exportsTrie) {
        this.module = module;
        this.log = log;
        if (exportNodes.hasRemaining()) {
            readExports(exportNodes, new byte[0x4000], 0);
        }
        if (table != null) {
            boolean findable = exportsTrie || exports.isEmpty();
            for (int i = 0; i < table.size(); i++) {
                if (table.getNameOffset(i) != 0) {
                    add(table, i, findable);
                }
            }
        }
    }

    /**
     * @return null when the library has none with this name
     */
    Symbol get(String name) {
        return symbols.get(name);
    }

    /**
     * @return a symbol that the library exports and that its symbol table does not have, null when there is none with this name
     */
    ExportSymbol getExport(String name) {
        return exports.get(name);
    }

    /**
     * @return a symbol that the library takes from another one, null when there is none with this name
     */
    MachOSymbol getOther(String name) {
        return others.get(name);
    }

    Collection<Symbol> getAll() {
        List<Symbol> result = new ArrayList<>(symbols.values());
        for (Map.Entry<String, ExportSymbol> entry : exports.entrySet()) {
            if (!symbols.containsKey(entry.getKey())) {
                result.add(entry.getValue());
            }
        }
        return result;
    }

    private void readExports(ByteBuffer buffer, byte[] name, int length) {
        int terminalSize = Utils.readULEB128(buffer).intValue();
        if (terminalSize != 0) {
            int end = buffer.position() + terminalSize;
            addExport(buffer, new String(name, 0, length));
            buffer.position(end);
        }

        int childrenCount = buffer.get() & 0xff;
        for (int i = 0; i < childrenCount; i++) {
            int childLength = length;
            byte b;
            while ((b = buffer.get()) != 0) {
                name[childLength++] = b;
            }
            ByteBuffer child = buffer.duplicate();
            child.position(Utils.readULEB128(buffer).intValue());
            readExports(child, name, childLength);
        }
    }

    private void addExport(ByteBuffer buffer, String name) {
        int flags = Utils.readULEB128(buffer).intValue();
        long address = 0;
        long other = 0;
        String importName = null;
        if ((flags & EXPORT_SYMBOL_FLAGS_REEXPORT) != 0) {
            other = Utils.readULEB128(buffer).longValue();
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte b;
            while ((b = buffer.get()) != 0) {
                baos.write(b);
            }
            importName = baos.toString();
        } else {
            address = Utils.readULEB128(buffer).longValue();
            if ((flags & EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER) != 0) {
                other = Utils.readULEB128(buffer).longValue();
            }
        }
        exports.put(name, new ExportSymbol(name, address, module, other, flags, importName));
        if (log.isDebugEnabled()) {
            log.debug("exportNode symbolName={}, address=0x{}, other=0x{}, importName={}, flags=0x{}", name, Long.toHexString(address), Long.toHexString(other), importName, Integer.toHexString(flags));
        }
    }

    private void add(SymbolTable table, int index, boolean findable) {
        String name = table.getName(index);
        int type = table.getType(index);
        MachOSymbol symbol = new MachOSymbol(module, table, index, name);
        if (log.isDebugEnabled()) {
            log.debug("nlist symbolName={}, type=0x{}, desc=0x{}, value=0x{}", name, Integer.toHexString(type), Integer.toHexString(table.getDescription(index)), Long.toHexString(table.getValue(index)));
        }
        if (table.isInSection(index) || (type & (N_TYPE | N_STAB)) == N_ABS) {
            // Only an external symbol is an export: a static function may have the same name. With an exports
            // trie the symbols that are not exported can be found by name too. The local ones come first in
            // the symbol table, so an export of the same name replaces them
            ExportSymbol export = symbol.isExternalSymbol() ? exports.remove(name) : null;
            if (export != null && symbol.getAddress() == export.getOtherWithBase()) {
                if (symbols.put(name, export) != null) {
                    log.warn("Replace exist symbol: {}, exportSymbol={}", name, export);
                }
            } else if (findable || export != null || isDispatchClass(name)) {
                Symbol old = symbols.put(name, symbol);
                if (old != null && !old.equals(symbol)) {
                    warnOfReplacing(old, symbol);
                }
            }
        } else if ((type & N_TYPE) == N_INDR) {
            String indirectSymbol = table.getString((int) table.getValue(index));
            if (!name.equals(indirectSymbol) && symbols.put(name, new IndirectSymbol(name, module, indirectSymbol)) != null) {
                log.warn("Replace exist symbol: {}, indirectSymbol={}", name, indirectSymbol);
            }
        } else {
            others.put(name, symbol);
        }
    }

    private void warnOfReplacing(Symbol old, Symbol symbol) {
        if (LoggerFactory.getLogger(AbstractEmulator.class).isDebugEnabled()) {
            String name = symbol.getName();
            log.warn("Replace exist symbol: {}, demangledSymbol={}, old=0x{}, symbol=0x{}, path={}", name, DemanglerFactory.createDemangler().demangle(name), Long.toHexString(old.getAddress()), Long.toHexString(symbol.getAddress()), module.getPath());
        }
    }

    /**
     * Whether it is one of the classes that libdispatch exports since iOS 10, as the overlay of Swift needs them.
     */
    private boolean isDispatchClass(String name) {
        return "libdispatch.dylib".equals(module.name) && name.startsWith("_OBJC_CLASS_$_OS_dispatch_");
    }

}
