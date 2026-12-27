package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.memory.Memory;
import org.junit.Test;

import java.io.File;
import java.io.IOException;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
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
    public void withoutHandler() throws IOException {
        for (BackendFactory factory : TestBackends.of(true)) {
            withoutHandler(AndroidEmulatorBuilder.for64Bit(), factory, "arm64-v8a");
        }
        for (BackendFactory factory : TestBackends.of(false)) {
            withoutHandler(AndroidEmulatorBuilder.for32Bit(), factory, "armeabi-v7a");
        }
    }

    private static void withoutHandler(AndroidEmulatorBuilder builder, BackendFactory factory, String abi) throws IOException {
        try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
            Memory memory = emulator.getMemory();
            memory.setLibraryResolver(new AndroidResolver(23));
            Module module = memory.load(new File("src/test/native/android/libs/" + abi + "/libfaults.so"));

            fails(emulator, module, "without_handler", "address=0x8,");
            fails(emulator, module, "handled_once", "address=0x18,");
            assertEquals("faults_handled", 1, module.callFunction(emulator, "faults_handled").intValue());
            fails(emulator, module, "no_space", "The stack has no space for the handler of signal 11");
            assertEquals("faults_handled", 0, module.callFunction(emulator, "faults_handled").intValue());
            assertNull(emulator.getFailure());
            fails(emulator, module, "while_blocked", "address=0x8,");
            assertEquals("faults_handled", 0, module.callFunction(emulator, "faults_handled").intValue());
            assertNull(emulator.getFailure());
        }
    }

    private static void fails(AndroidEmulator emulator, Module module, String function, String message) {
        assertEquals(function, -1, module.callFunction(emulator, function).intValue());
        assertNotNull(function, emulator.getFailure());
        assertTrue(emulator.getFailure().getMessage(), emulator.getFailure().getMessage().contains(message));
    }

}
