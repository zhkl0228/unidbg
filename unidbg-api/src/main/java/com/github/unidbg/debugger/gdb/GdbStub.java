package com.github.unidbg.debugger.gdb;

import com.github.unidbg.Emulator;

/**
 * A gdb server: connect with <code>target remote :1234</code>. The target stops at the first instruction it runs
 * after the attach, and waits for the client there.
 * @author Humberto Silva Naves
 */
public final class GdbStub extends GdbRemoteServer {

    /**
     * gdb names no default port; 1234 is the one of the gdb stub of QEMU (qemu -s), which gdb users know.
     */
    public static final int DEFAULT_PORT = 1234;

    public GdbStub(Emulator<?> emulator) {
        super(emulator, DEFAULT_PORT);
        startServer();
    }

    @Override
    public String toString() {
        return "gdb";
    }
}
