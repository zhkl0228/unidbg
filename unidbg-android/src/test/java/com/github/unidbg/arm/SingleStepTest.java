package com.github.unidbg.arm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.DebugHook;
import com.github.unidbg.arm.backend.HypervisorFactory;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.Test;
import unicorn.UnicornConst;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertEquals;

/**
 * A single step breaks after its count of instructions, whether a code hook sees them, sees others or there is none.
 */
public class SingleStepTest {

    /** @param hooked the first and the last instruction the code hook sees. */
    private void check(BackendFactory factory, int[] hooked, String... expected) throws IOException {
        try (AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
            Backend backend = emulator.getBackend();
            UnidbgPointer code = emulator.getMemory().mmap(0x1000, UnicornConst.UC_PROT_ALL);
            // mov x0, #1; add x0, x0, #1 five times; ret
            code.write(0, new int[]{0xd2800020, 0x91000400, 0x91000400, 0x91000400, 0x91000400, 0x91000400, 0xd65f03c0}, 0, 7);
            List<String> seen = new ArrayList<>();
            class Hook implements CodeHook, DebugHook {
                @Override
                public void hook(Backend backend, long address, int size, Object user) {
                    seen.add("hook " + (address - code.peer) / 4);
                }
                @Override
                public void onBreak(Backend backend, long address, int size, Object user) {
                    seen.add("break " + (address - code.peer) / 4);
                    if (address == code.peer + 4) {
                        backend.setSingleStep(3);
                    }
                }
                @Override
                public void onAttach(UnHook unHook) {
                }
                @Override
                public void detach() {
                }
            }
            if (hooked != null) {
                backend.hook_add_new(new Hook(), code.peer + hooked[0] * 4L, code.peer + hooked[1] * 4L, null);
            }
            backend.debugger_add(new Hook(), 1, 0, null);
            backend.addBreakPoint(code.peer + 4, null, false);
            assertEquals(6, Module.emulateFunction(emulator, code.peer).intValue());
            assertEquals(Arrays.asList(expected), seen);
        }
    }

    /** dynarmic and KVM are left out: a breakpoint is a brk there, which the debugger of the emulator knows */
    private void check(int[] hooked, String... expected) throws IOException {
        check(new Unicorn2Factory(false), hooked, expected);
        if (Boolean.getBoolean("test.hypervisor")) { // see TestBackends
            check(new HypervisorFactory(false), hooked, expected);
        }
    }

    @Test
    public void noHook() throws IOException {
        check(null, "break 1", "break 4");
    }

    @Test
    public void hookAll() throws IOException {
        check(new int[]{0, 6}, "hook 0", "hook 1", "break 1", "hook 2", "hook 3", "hook 4", "break 4", "hook 5", "hook 6");
    }

    @Test
    public void hookOthers() throws IOException {
        check(new int[]{2, 3}, "break 1", "hook 2", "hook 3", "break 4");
    }

    /** The hypervisor has a hardware breakpoint for the hook then, as for that of the debugger. */
    @Test
    public void hookOne() throws IOException {
        check(new int[]{1, 1}, "hook 1", "break 1", "break 4");
        check(new int[]{3, 3}, "break 1", "hook 3", "break 4");
        check(new int[]{4, 4}, "break 1", "hook 4", "break 4");
    }

}
