package com.github.unidbg.arm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.HypervisorFactory;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.Test;
import unicorn.Arm64Const;
import unicorn.ArmConst;
import unicorn.UnicornConst;

import java.io.IOException;

import static org.junit.Assert.assertEquals;

/**
 * A pc a read hook writes is taken after the instruction, which makes its other accesses and writes its registers.
 */
public class MemoryHookPcTest {

    private static final int DATA = 0x800;

    /** @param insn loads x0 and x2, or r0 and r2, from the address in x1 or r1, which moves on past them. */
    private void check(BackendFactory factory, boolean is64Bit, int insn) throws IOException {
        AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
        try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
            Backend backend = emulator.getBackend();
            UnidbgPointer code = emulator.getMemory().mmap(0x1000, UnicornConst.UC_PROT_ALL);
            int skipped = is64Bit ? 0xd2800000 : 0xe3a00000; // mov x0, #0; mov r0, #0
            int ret = is64Bit ? 0xd65f03c0 : 0xe12fff1e;
            code.write(0, new int[]{insn, skipped, ret}, 0, 3);
            int size = emulator.getPointerSize();
            code.setInt(DATA, 0x11);
            code.setInt(DATA + size, 0x22);
            int[] hits = new int[1];
            backend.hook_add_new(new ReadHook() {
                @Override
                public void hook(Backend backend, long address, int size, Object user) {
                    hits[0]++;
                    backend.reg_write(is64Bit ? Arm64Const.UC_ARM64_REG_PC : ArmConst.UC_ARM_REG_PC, code.peer + 8);
                }
                @Override
                public void onAttach(UnHook unHook) {
                }
                @Override
                public void detach() {
                }
            }, code.peer + DATA, code.peer + DATA + size * 2L - 1, null);
            assertEquals(0x11, Module.emulateFunction(emulator, code.peer, 0, code.share(DATA), 0).intValue());
            assertEquals(2, hits[0]);
            assertEquals(0x22, backend.reg_read(is64Bit ? Arm64Const.UC_ARM64_REG_X2 : ArmConst.UC_ARM_REG_R2).intValue());
            assertEquals((int) code.peer + DATA + size * 2, backend.reg_read(is64Bit ? Arm64Const.UC_ARM64_REG_X1 : ArmConst.UC_ARM_REG_R1).intValue());
        }
    }

    private void check(boolean is64Bit, int insn) throws IOException {
        check(new Unicorn2Factory(false), is64Bit, insn);
        check(new DynarmicFactory(false), is64Bit, insn);
        if (is64Bit && Boolean.getBoolean("test.hypervisor")) { // see JniNestedCallTest
            check(new HypervisorFactory(false), true, insn);
        }
    }

    @Test
    public void ldm32() throws IOException {
        check(false, 0xe8b10005); // ldm r1!, {r0, r2}
    }

    @Test
    public void ldp64() throws IOException {
        check(true, 0xa8c10820); // ldp x0, x2, [x1], #16
    }

}
