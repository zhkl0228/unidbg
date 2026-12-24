package com.github.unidbg.arm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.Test;

import java.io.IOException;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * An emulator takes one call at a time: a second thread is told so, and the call of the first goes on.
 */
public class CallingThreadTest {

    @Test
    public void callWhileAnotherThreadDoes() throws IOException {
        try (AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().addBackendFactory(new Unicorn2Factory(false)).build()) {
            AtomicReference<Throwable> thrown = new AtomicReference<>();
            SvcMemory svcMemory = emulator.getSvcMemory();
            UnidbgPointer seven = svcMemory.registerSvc(new Arm64Svc() {
                @Override
                public long handle(Emulator<?> emulator) {
                    return 7;
                }
            });
            UnidbgPointer function = svcMemory.registerSvc(new Arm64Svc() {
                @Override
                public long handle(Emulator<?> emulator) {
                    Thread thread = new Thread(() -> Module.emulateFunction(emulator, seven.peer), "second");
                    thread.setUncaughtExceptionHandler((t, e) -> thrown.set(e));
                    thread.start();
                    try {
                        thread.join();
                    } catch (InterruptedException e) {
                        throw new IllegalStateException(e);
                    }
                    RegisterContext context = emulator.getContext();
                    return Module.emulateFunction(emulator, seven.peer).intValue() + context.getIntArg(0);
                }
            });
            assertEquals(12, Module.emulateFunction(emulator, function.peer, 5).intValue());
            assertEquals(IllegalStateException.class, thrown.get().getClass());
            assertTrue(thrown.get().getMessage(), thrown.get().getMessage().contains("second"));

            Thread thread = new Thread(() -> thrown.set(new Exception(Module.emulateFunction(emulator, seven.peer).toString())));
            thread.start();
            thread.join();
            assertEquals("7", thrown.get().getMessage());
        } catch (InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }
}
