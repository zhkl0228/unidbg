package com.github.unidbg.arm.backend;

import com.github.unidbg.Emulator;

/**
 * The default backend; add it only to put unicorn2 ahead of other backend factories.
 */
public class Unicorn2Factory extends BackendFactory {

    public Unicorn2Factory(boolean fallbackUnicorn) {
        super(fallbackUnicorn);
    }

    @Override
    protected Backend newBackendInternal(Emulator<?> emulator, boolean is64Bit) {
        return new Unicorn2Backend(emulator, is64Bit);
    }

}
