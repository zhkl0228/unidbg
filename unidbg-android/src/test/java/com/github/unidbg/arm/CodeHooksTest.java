package com.github.unidbg.arm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.Test;
import unicorn.UnicornConst;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;

/**
 * Several code hooks at once, of which each backend has any number for one instruction, and at least one for a range.
 */
public class CodeHooksTest {

    /** The number of each instruction that a hook sees. */
    private final List<Integer> seen = new ArrayList<>();

    private class Hook implements CodeHook {
        private final long code;
        private UnHook unHook;
        Hook(long code) {
            this.code = code;
        }
        @Override
        public void hook(Backend backend, long address, int size, Object user) {
            seen.add((int) (address - code) / 4);
        }
        @Override
        public void onAttach(UnHook unHook) {
            this.unHook = unHook;
        }
        @Override
        public void detach() {
            unHook.unhook();
        }
    }

    private Hook add(Backend backend, Hook hook, int first, int last) {
        backend.hook_add_new(hook, hook.code + first * 4L, hook.code + last * 4L, null);
        return hook;
    }

    /**
     * @return a function: mov x0, #1; add x0, x0, #1 five times; ret
     */
    private static UnidbgPointer writeCode(AndroidEmulator emulator) {
        UnidbgPointer code = emulator.getMemory().mmap(0x1000, UnicornConst.UC_PROT_ALL);
        code.write(0, new int[]{0xd2800020, 0x91000400, 0x91000400, 0x91000400, 0x91000400, 0x91000400, 0xd65f03c0}, 0, 7);
        return code;
    }

    private void check(AndroidEmulator emulator, UnidbgPointer code, Integer... expected) {
        seen.clear();
        assertEquals(6, Module.emulateFunction(emulator, code.peer).intValue());
        assertEquals(emulator.getBackend().getClass().getSimpleName(), Arrays.asList(expected), seen);
    }

    @Test
    public void several() throws IOException {
        for (BackendFactory factory : TestBackends.of(true)) {
            try (AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
                Backend backend = emulator.getBackend();
                UnidbgPointer code = writeCode(emulator);
                Hook first = add(backend, new Hook(code.peer), 1, 1), third = add(backend, new Hook(code.peer), 3, 3);
                check(emulator, code, 1, 3);
                Hook range = add(backend, new Hook(code.peer), 4, 5);
                check(emulator, code, 1, 3, 4, 5);
                add(backend, new Hook(code.peer), 1, 1); // another one there
                first.detach();
                check(emulator, code, 1, 3, 4, 5);
                range.detach();
                third.detach();
                check(emulator, code, 1);
            }
        }
    }

    @Test
    public void removeItself() throws IOException {
        for (BackendFactory factory : TestBackends.of(true)) {
            try (AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
                UnidbgPointer code = writeCode(emulator);
                add(emulator.getBackend(), new Hook(code.peer) {
                    @Override
                    public void hook(Backend backend, long address, int size, Object user) {
                        super.hook(backend, address, size, user);
                        detach();
                    }
                }, 2, 2);
                check(emulator, code, 2);
                check(emulator, code);
            }
        }
    }

    /**
     * The stop is only for the code that runs, not for what the emulator runs next.
     */
    @Test
    public void stopAndThrow() throws IOException {
        for (BackendFactory factory : TestBackends.of(true)) {
            try (AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
                UnidbgPointer code = writeCode(emulator);
                Hook hook = add(emulator.getBackend(), new Hook(code.peer) {
                    @Override
                    public void hook(Backend backend, long address, int size, Object user) {
                        super.hook(backend, address, size, user);
                        backend.emu_stop();
                        throw new IllegalStateException("The hook throws");
                    }
                }, 2, 2);
                Module.emulateFunction(emulator, code.peer);
                assertEquals("The hook throws", emulator.getFailure().getMessage());
                assertEquals(Collections.singletonList(2), seen);
                hook.detach();
                check(emulator, code);
            }
        }
    }

}
