package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.Test;

import java.io.File;
import java.io.IOException;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

/**
 * A library that is written in Go, src/test/native/go. An initializer starts its runtime, which has threads of its own.
 */
public class GoTest {

    @Test
    public void library() throws IOException {
        for (BackendFactory factory : AbstractNativeTest.backendFactories()) {
            try (Emulator<DarwinFileIO> emulator = DarwinEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
                Memory memory = emulator.getMemory();
                memory.setLibraryResolver(new DarwinResolver());
                emulator.getSyscallHandler().setEnableThreadDispatcher(true);
                Module module = memory.load(new File("src/test/resources/example_binaries/libgo_library.dylib"));
                assertEquals("ios", string(emulator, module.callFunction(emulator, "_go_started")));
                assertEquals(4950, module.callFunction(emulator, "_go_routines", 100).longValue());
                assertEquals("runtime error: invalid memory address or nil pointer dereference", string(emulator, module.callFunction(emulator, "_go_panic", 0)));
            }
        }
    }

    private static String string(Emulator<?> emulator, Number address) {
        UnidbgPointer string = UnidbgPointer.pointer(emulator, address.longValue());
        assertNotNull(string);
        return string.getString(0);
    }

}
