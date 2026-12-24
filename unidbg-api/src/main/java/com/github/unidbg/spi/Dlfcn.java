package com.github.unidbg.spi;

import com.github.unidbg.Emulator;
import com.github.unidbg.Symbol;
import com.github.unidbg.hook.HookListener;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.serialize.Serializable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.DataOutput;

public abstract class Dlfcn implements HookListener, Serializable {

    private static final Logger log = LoggerFactory.getLogger(Dlfcn.class);

    protected final UnidbgPointer error;

    protected Dlfcn(SvcMemory svcMemory) {
        error = svcMemory.allocate(0x80, "Dlfcn.error");
        assert error != null;
        error.setMemory(0, 0x80, (byte) 0);
    }

    protected final void clearError() {
        error.setMemory(0, 0x80, (byte) 0);
    }

    protected final long dlsym(Emulator<?> emulator, long handle, String symbolName) {
        Memory memory = emulator.getMemory();
        Symbol symbol = memory.dlsym(handle, symbolName);
        if (symbol == null) {
            log.info("Find symbol \"{}\" failed: handle=0x{}, LR={}", symbolName, Long.toHexString(handle), emulator.getContext().getLRPointer());
            this.error.setString(0, "Find symbol " + symbolName + " failed");
            return 0;
        }
        clearError();
        return symbol.getAddress();
    }

    protected static UnidbgPointer writeCode(SvcMemory svcMemory, String name, byte[] code) {
        UnidbgPointer pointer = svcMemory.allocate(code.length, name);
        pointer.write(code);
        if (log.isDebugEnabled()) {
            log.debug("{}: pointer={}", name, pointer);
        }
        return pointer;
    }

    @Override
    public void serialize(DataOutput out) {
        throw new UnsupportedOperationException();
    }
}
