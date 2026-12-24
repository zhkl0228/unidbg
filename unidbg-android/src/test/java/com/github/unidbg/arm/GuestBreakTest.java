package com.github.unidbg.arm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.After;
import org.junit.Test;
import unicorn.UnicornConst;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * A breakpoint instruction of the program itself opens the debugger, which goes on or steps behind it.
 */
public class GuestBreakTest {

    private static final int[] CODE64 = {0xd42000a0, 0x528000e0, 0xd65f03c0}; // brk #5; mov w0, #7; ret
    private static final int[] ARM = {0xe1200075, 0xe3a00007, 0xe12fff1e}; // bkpt #5; mov r0, #7; bx lr
    private static final int[] THUMB = {0x2007be05, 0x4770}; // bkpt #5; movs r0, #7; bx lr

    private final InputStream in = System.in;

    @After
    public void restoreInput() {
        System.setIn(in);
    }

    @Test
    public void testUnicorn2() throws IOException {
        run(new Unicorn2Factory(false));
    }

    @Test
    public void testDynarmic() throws IOException {
        run(new DynarmicFactory(false));
    }

    private void run(BackendFactory factory) throws IOException {
        run(factory, true, CODE64, 0, 4);
        run(factory, false, ARM, 0, 4);
        run(factory, false, THUMB, 1, 2);
    }

    private void run(BackendFactory factory, boolean is64Bit, int[] code, int thumb, int size) throws IOException {
        AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
        try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
            UnidbgPointer pointer = emulator.getMemory().mmap(emulator.getPageAlign(), UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC);
            pointer.write(0, code, 0, code.length);
            List<Long> executed = new ArrayList<>();
            emulator.getBackend().hook_add_new(new CodeHook() {
                @Override
                public void hook(Backend backend, long address, int size, Object user) {
                    executed.add(address - pointer.peer);
                }
                @Override
                public void onAttach(UnHook unHook) {
                }
                @Override
                public void detach() {
                }
            }, pointer.peer, pointer.peer + 0x100, null);

            for (String commands : new String[]{"c\n", "s\nc\n"}) {
                executed.clear();
                System.setIn(new ByteArrayInputStream(commands.getBytes(StandardCharsets.UTF_8)));
                assertEquals(7, Module.emulateFunction(emulator, pointer.peer + thumb, 3).intValue());
                assertEquals("all commands taken", 0, System.in.available());
                assertEquals(Arrays.asList(0L, (long) size, 2L * size), executed);
            }

            assertEquals(-1, Module.emulateFunction(emulator, pointer.peer + thumb, 3).intValue());
            assertTrue(emulator.getFailure().getMessage(), emulator.getFailure().getMessage().contains(is64Bit ? "brk #0x5" : "bkpt #0x5"));
        }
    }
}
