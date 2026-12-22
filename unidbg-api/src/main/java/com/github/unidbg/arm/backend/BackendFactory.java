package com.github.unidbg.arm.backend;

import com.github.unidbg.Emulator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collection;

public abstract class BackendFactory {

    private static final Logger log = LoggerFactory.getLogger(BackendFactory.class);

    private final boolean fallbackUnicorn;

    /**
     * @param fallbackUnicorn when this backend cannot be created, go on with the next factory and in the end the
     *                        default unicorn2 backend instead of failing
     */
    protected BackendFactory(boolean fallbackUnicorn) {
        this.fallbackUnicorn = fallbackUnicorn;
    }

    private Backend newBackend(Emulator<?> emulator, boolean is64Bit) {
        try {
            return newBackendInternal(emulator, is64Bit);
        } catch (Throwable e) {
            log.trace("newBackend failed", e);
            if (fallbackUnicorn) {
                return null;
            } else {
                throw e;
            }
        }
    }

    protected abstract Backend newBackendInternal(Emulator<?> emulator, boolean is64Bit);

    public static Backend createBackend(Emulator<?> emulator, boolean is64Bit, Collection<BackendFactory> backendFactories) {
        log.trace("create backend: is64Bit={}, backendFactories={}", is64Bit, backendFactories);
        if (backendFactories != null) {
            for (BackendFactory factory : backendFactories) {
                Backend backend = factory.newBackend(emulator, is64Bit);
                if (backend != null) {
                    return backend;
                }
            }
        }
        return new Unicorn2Backend(emulator, is64Bit);
    }

}
