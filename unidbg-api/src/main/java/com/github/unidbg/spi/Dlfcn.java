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
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public abstract class Dlfcn implements HookListener, Serializable {

    private static final Logger log = LoggerFactory.getLogger(Dlfcn.class);

    private static final int ERROR_SIZE = 0x200;

    private final UnidbgPointer error;
    private boolean failed; // since the last dlerror

    protected Dlfcn(SvcMemory svcMemory) {
        error = svcMemory.allocate(ERROR_SIZE, "Dlfcn.error");
    }

    protected final void clearError() {
        failed = false;
    }

    /**
     * @param message of which the buffer has as much as fits
     */
    protected final void setError(String message) {
        byte[] text = message.getBytes(StandardCharsets.UTF_8);
        error.write(Arrays.copyOf(Arrays.copyOf(text, ERROR_SIZE - 1), ERROR_SIZE));
        failed = true;
    }

    /**
     * What dlerror returns: each error only once.
     */
    protected final long takeError() {
        long message = failed ? error.peer : 0;
        clearError();
        return message;
    }

    protected final long dlsym(Emulator<?> emulator, long handle, String symbolName) {
        Memory memory = emulator.getMemory();
        Symbol symbol = memory.dlsym(handle, symbolName);
        if (symbol == null) {
            log.info("Find symbol \"{}\" failed: handle=0x{}, LR={}", symbolName, Long.toHexString(handle), emulator.getContext().getLRPointer());
            setError("Find symbol " + symbolName + " failed");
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
