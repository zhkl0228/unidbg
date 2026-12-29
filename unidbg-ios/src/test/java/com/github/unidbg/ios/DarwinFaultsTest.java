package com.github.unidbg.ios;

import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import org.junit.Test;

import java.io.IOException;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/**
 * Instructions that fault, which the guest has handlers for. The functions are in src/test/native/faults.c.
 */
public class DarwinFaultsTest extends AbstractNativeTest {

    public DarwinFaultsTest() {
        super("libfaults.dylib");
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
    public void withoutHandler() {
        for (BackendFactory factory : backendFactories()) {
            try (DarwinApp app = open(libraryName, factory)) {
                app.load();
                fails(app, "without_handler", "address=0x8,");
                fails(app, "handled_once", "address=0x18,");
                assertEquals(1, app.call("faults_handled").intValue());
                assertNull(app.getEmulator().getFailure());
            }
        }
    }

    private static void fails(DarwinApp app, String function, String message) {
        IllegalStateException e = assertThrows(function, IllegalStateException.class, () -> app.call(function));
        assertSame(app.getEmulator().getFailure(), e.getCause());
        assertTrue(e.getMessage(), e.getMessage().contains(message));
    }

}
