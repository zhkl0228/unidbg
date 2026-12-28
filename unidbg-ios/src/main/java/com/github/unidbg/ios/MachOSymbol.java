package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Symbol;

public class MachOSymbol extends Symbol implements MachO {

    private final MachOModule module;
    private final int type;
    private final int description;
    private final long value;

    MachOSymbol(MachOModule module, SymbolTable table, int index, String name) {
        super(name);

        this.module = module;
        this.type = table.getType(index);
        this.description = table.getDescription(index);
        this.value = table.getValue(index);
    }

    private boolean isAbsolute() {
        return (type & N_TYPE) == N_ABS;
    }

    @Override
    public Number call(Emulator<?> emulator, Object... args) {
        if (isAbsolute()) {
            throw new UnsupportedOperationException();
        }
        return module.callFunction(emulator, getValue(), args);
    }

    @Override
    public long getAddress() {
        if (isAbsolute()) {
            return getValue();
        }
        return module.base + getValue();
    }

    @Override
    public long getValue() {
        boolean isThumb = (description & N_ARM_THUMB_DEF) != 0;
        return value + (isThumb ? 1 : 0);
    }

    public int getLibraryOrdinal() {
        return description >> 8;
    }

    @Override
    public boolean isUndef() {
        return (type & N_TYPE) == N_UNDF;
    }

    public boolean isExternalSymbol() {
        return (type & N_EXT) != 0;
    }

    boolean isWeakReference() {
        return (description & N_WEAK_REF) != 0;
    }

    @Override
    public String getModuleName() {
        return module.name;
    }

}
