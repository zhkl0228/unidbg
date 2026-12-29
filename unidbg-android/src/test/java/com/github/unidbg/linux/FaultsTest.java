package com.github.unidbg.linux;

import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.linux.android.AndroidApp;
import org.junit.Test;

import java.io.IOException;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/**
 * Instructions that fault, which the guest has handlers for. The functions are in src/test/native/android/faults.c, the
 * numbers are what they return on Linux.
 */
public class FaultsTest extends NativeLibraryTest {

    public FaultsTest() {
        super("faults");
    }

    @Test
    public void unmapped() throws IOException {
        check(111, "unmapped");
    }

    @Test
    public void denied() throws IOException {
        check(111, "denied");
    }

    @Test
    public void unaligned() throws IOException {
        skip(DynarmicFactory.class); // does the access
        check(11, "unaligned");
    }

    @Test
    public void instructions() throws IOException {
        check(11, "instructions");
        check32(11, "thumb_instructions");
    }

    @Test
    public void inItBlock() throws IOException {
        check32(11, "in_it_block");
    }

    @Test
    public void runAgain() throws IOException {
        check(11, "run_again");
    }

    @Test
    public void jumpOut() throws IOException {
        check(100100, "jump_out");
    }

    @Test
    public void maskOfContext() throws IOException {
        check(1111, "mask_of_context");
    }

    @Test
    public void registers() throws IOException {
        check(111111, "registers");
    }

    @Test
    public void alternateStack() throws IOException {
        check(11111111, "alternate_stack");
    }

    @Test
    public void stackOfThread() throws IOException {
        check(1111, "stack_of_thread");
    }

    @Test
    public void stackAfterHandler() throws IOException {
        check(11, "stack_after_handler");
    }

    @Test
    public void inHandler() throws IOException {
        check(11, "in_handler");
    }

    @Test
    public void jumpToHandler() throws IOException {
        check(1123, "jump_to_handler");
    }

    @Test
    public void inThread() throws IOException {
        check(1111, "in_thread");
    }

    /** What ends the process on a device ends the call, as without any signals. */
    @Test
    public void withoutHandler() {
        for (BackendFactory factory : TestBackends.of(true)) {
            withoutHandler(factory, "arm64-v8a");
        }
        for (BackendFactory factory : TestBackends.of(false)) {
            withoutHandler(factory, "armeabi-v7a");
        }
    }

    private static void withoutHandler(BackendFactory factory, String abi) {
        try (AndroidApp app = builder("faults", abi, factory).open()) {
            app.load();
            fails(app, "without_handler", "address=0x8,");
            fails(app, "handled_once", "address=0x18,");
            assertEquals("faults_handled", 1, app.call("faults_handled").intValue());
            fails(app, "no_space", "The stack has no space for the handler of signal 11");
            assertEquals("faults_handled", 0, app.call("faults_handled").intValue());
            assertNull(app.getEmulator().getFailure());
            fails(app, "handler_fails", "address=0x28,");
            fails(app, "while_blocked", "address=0x8,");
            assertEquals("faults_handled", 0, app.call("faults_handled").intValue());
            assertNull(app.getEmulator().getFailure());
        }
    }

    private static void fails(AndroidApp app, String function, String message) {
        IllegalStateException e = assertThrows(function, IllegalStateException.class, () -> app.call(function));
        assertSame(app.getEmulator().getFailure(), e.getCause());
        assertTrue(e.getMessage(), e.getMessage().contains(message));
    }

}
