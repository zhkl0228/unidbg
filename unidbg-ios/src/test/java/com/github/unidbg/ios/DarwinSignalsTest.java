package com.github.unidbg.ios;

import com.github.unidbg.arm.backend.BackendFactory;
import org.junit.Test;

import java.io.File;
import java.io.IOException;

import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/**
 * Signals, their masks and the calls that wait for them
 */
public class DarwinSignalsTest extends AbstractNativeTest {

    public DarwinSignalsTest() {
        super("libsignals.dylib");
    }

    @Test
    public void masks() throws IOException {
        check("blocked_signals", "ignored_signals", "handler_masks");
    }

    @Test
    public void threads() throws IOException {
        check("threads_of_signals", "workers_take_no_signals");
    }

    @Test
    public void waits() throws IOException {
        check("waits_for_signals", "suspends");
    }

    @Test
    public void select() throws IOException {
        check("masked_selects");
    }

    @Test
    public void abort() throws IOException {
        check("handled_abort", "handled_reason");
        for (BackendFactory factory : backendFactories()) {
            assertFails(factory, "abort_with_reason_of_library", "The guest called abort() with a reason: a reason, namespace=8, code=0x5, payload=01020304");
            assertFails(factory, "abort_with_message", "The guest called abort() with a reason: libsignals.dylib: a first message; libsignals.dylib: and a second");
            assertFails(factory, "terminate_with_reason", "The guest ended itself with a reason: none, namespace=8, code=0x5, payload=none");
        }
    }

    private static void assertFails(BackendFactory factory, String function, String message) {
        try (DarwinApp app = DarwinApp.builder(new File("src/test/resources/example_binaries/libsignals.dylib")).addBackendFactory(factory).open()) {
            app.load();
            IllegalStateException failure = assertThrows(IllegalStateException.class, () -> app.call(function));
            assertTrue(failure.getMessage(), failure.getMessage().contains(message));
        }
    }

    @Test
    public void withoutThreads() throws IOException {
        threads = false;
        check("blocked_signals", "ignored_signals", "handler_masks");
    }

}
