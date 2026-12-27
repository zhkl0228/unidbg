package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.memory.Memory;
import org.junit.Test;

import java.io.File;
import java.io.IOException;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * Instructions that fault, which the guest has handlers for. The functions are in src/test/native/faults.c.
 */
public class DarwinFaultsTest extends AbstractNativeTest {

    private static final String LIBRARY = "libfaults.dylib";

    public DarwinFaultsTest() {
        super(LIBRARY);
    }

    @Test
    public void accesses() throws IOException {
        check("unmapped", "denied");
    }

    @Test
    public void unaligned() throws IOException {
        skipped = DynarmicFactory.class; // does the access
        check("unaligned");
    }

    @Test
    public void instructions() throws IOException {
        check("instructions");
    }

    @Test
    public void goesOn() throws IOException {
        check("run_again", "jump_out", "mask_of_context", "registers");
    }

    @Test
    public void alternateStack() throws IOException {
        check("alternate_stack");
    }

    @Test
    public void inHandler() throws IOException {
        check("in_handler", "jump_to_handler");
    }

    @Test
    public void inThread() throws IOException {
        check("in_thread");
    }

    /** What ends the process on a device ends the call, as without any signals. */
    @Test
    public void withoutHandler() throws IOException {
        for (BackendFactory factory : backendFactories()) {
            try (Emulator<DarwinFileIO> emulator = createEmulator(factory)) {
                Memory memory = emulator.getMemory();
                memory.setLibraryResolver(libraryResolver);
                Module module = memory.load(new File("src/test/resources/example_binaries", LIBRARY));

                fails(emulator, module, "_without_handler", "address=0x8,");
                fails(emulator, module, "_handled_once", "address=0x18,");
                assertEquals(1, module.callFunction(emulator, "_faults_handled").intValue());
                assertNull(emulator.getFailure());
            }
        }
    }

    private static void fails(Emulator<?> emulator, Module module, String function, String message) {
        assertEquals(function, -1, module.callFunction(emulator, function).intValue());
        assertNotNull(function, emulator.getFailure());
        assertTrue(emulator.getFailure().getMessage(), emulator.getFailure().getMessage().contains(message));
    }

}
