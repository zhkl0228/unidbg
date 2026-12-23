package com.github.unidbg.debugger.gdb;

import com.github.unidbg.Emulator;

/**
 * A gdb server: connect with <code>target remote :23946</code>. The target stops at the first instruction it runs
 * after the attach, and waits for the client there.
 * @author Humberto Silva Naves
 */
public final class GdbStub extends GdbRemoteServer {

    public GdbStub(Emulator<?> emulator) {
        super(emulator);
        startServer();
    }

    @Override
    public String toString() {
        return "gdb";
    }
}
