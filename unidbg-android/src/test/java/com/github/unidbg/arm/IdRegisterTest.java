package com.github.unidbg.arm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.HypervisorFactory;
import com.github.unidbg.arm.backend.KvmFactory;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.debugger.Breaker;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.ARM64SyscallHandler;
import com.github.unidbg.linux.android.AndroidARM64Emulator;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.UnixSyscallHandler;
import org.junit.Test;
import unicorn.Arm64Const;
import unicorn.UnicornConst;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/**
 * 64-bit code runs at EL0: the kernel answers its reads of the ID registers, and nothing else of EL1 is there.
 */
public class IdRegisterTest {

    private static final int RET = 0xd65f03c0;

    private interface Check {
        void check(AndroidEmulator emulator, UnidbgPointer code) throws IOException;
    }

    /** An undefined instruction would open the debugger, which waits for a command */
    private static final Breaker NO_DEBUGGER = new Breaker() {
        @Override
        public void debug(String reason) {
        }
        @Override
        public void brk(UnidbgPointer pc, int svcNumber) {
            throw new UnsupportedOperationException();
        }
    };

    private static List<BackendFactory> factories() {
        List<BackendFactory> factories = new ArrayList<>(Arrays.asList(new Unicorn2Factory(false), new DynarmicFactory(false)));
        if (Boolean.getBoolean("test.hypervisor")) { // see JniNestedCallTest
            factories.add(new HypervisorFactory(false));
        }
        if (Boolean.getBoolean("test.kvm")) {
            factories.add(new KvmFactory(false));
        }
        return factories;
    }

    private static void check(Check check) throws IOException {
        for (BackendFactory factory : factories()) {
            try (AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
                emulator.getSyscallHandler().setBreaker(NO_DEBUGGER);
                check.check(emulator, emulator.getMemory().mmap(emulator.getPageAlign(), UnicornConst.UC_PROT_ALL));
            }
        }
    }

    /** mrs x&lt;rt&gt;, s3_0_c0_c&lt;crm&gt;_&lt;op2&gt; */
    private static int mrs(int crm, int op2, int rt) {
        return 0xd5380000 | crm << 8 | op2 << 5 | rt;
    }

    private static long run(AndroidEmulator emulator, UnidbgPointer code, int... instructions) {
        code.write(0, instructions, 0, instructions.length);
        code.setInt(instructions.length * 4L, RET);
        emulator.getBackend().removeJitCodeCache(code.peer, code.peer + instructions.length * 4L + 4);
        return Module.emulateFunction(emulator, code.peer, code.share(0x800)).longValue();
    }

    /** As a program reads them on Linux, where the fields that say something of the CPU differ */
    @Test
    public void values() throws IOException {
        check((emulator, code) -> {
            for (int crm = 0; crm < 16; crm++) {
                for (int op2 = 0; op2 < 8; op2++) {
                    String register = emulator.getBackend().getClass().getSimpleName() + " s3_0_c0_c" + crm + "_" + op2;
                    long value = run(emulator, code, mrs(crm, op2, 0));
                    if (crm == 0 ? op2 == 0 || op2 == 5 || op2 == 6 : crm >= 2 && crm <= 7) {
                        assertNull(register, emulator.getFailure());
                        long expected = op2 == 5 && crm == 0 ? 0x80000000L : op2 != 0 ? 0 : crm == 0 ? 0x410fd034 : crm == 4 ? 0x11 : crm == 5 ? 6 : crm == 6 ? 0x11120 : crm == 7 ? 0xff000000L : 0;
                        assertEquals(register, expected, value);
                    } else {
                        assertNotNull(register, emulator.getFailure());
                        assertEquals(register, code, emulator.getContext().getPCPointer());
                    }
                }
            }
        });
    }

    /** Several in a row, the last general registers, and the zero register, which stays as it is */
    @Test
    public void registers() throws IOException {
        check((emulator, code) -> {
            Backend backend = emulator.getBackend();
            // mov x9, x30; mov x10, x29; mrs x28, x29, x30, xzr; x1 = x28 + x29 * 2 + x30 * 4 + xzr; restore; mov x0, x1
            long value = run(emulator, code, 0xaa1e03e9, 0xaa1d03ea, mrs(4, 0, 28), mrs(5, 0, 29), mrs(6, 0, 30), mrs(0, 0, 31),
                    0x8b1d0781, 0x8b1e0821, 0x8b1f0021, 0xaa0903fe, 0xaa0a03fd, 0xaa0103e0);
            assertNull(emulator.getFailure());
            assertEquals(0x11 + 6 * 2 + 0x11120 * 4, value);
            assertEquals(0x11, backend.reg_read(Arm64Const.UC_ARM64_REG_X28).longValue());
        });
    }

    @Test
    public void codeHook() throws IOException {
        check((emulator, code) -> {
            List<Long> seen = new ArrayList<>();
            emulator.getBackend().hook_add_new(new CodeHook() {
                @Override
                public void hook(Backend backend, long address, int size, Object user) {
                    seen.add((address - code.peer) / 4);
                }
                @Override
                public void onAttach(UnHook unHook) {
                }
                @Override
                public void detach() {
                }
            }, code.peer, code.peer + 0x100, null);
            // mov x0, #1; mrs x1, midr_el1; mrs x0, id_aa64isar0_el1; add x0, x0, #1; ret
            assertEquals(0x11121, run(emulator, code, 0xd2800020, mrs(0, 0, 1), mrs(6, 0, 0), 0x91000400));
            assertEquals(Arrays.asList(0L, 1L, 2L, 3L, 4L), seen);
        });
    }

    /** What else EL0 has, and has not */
    @Test
    public void userMode() throws IOException {
        check((emulator, code) -> {
            // mrs x1, ctr_el0; mrs x1, dczid_el0; mrs x1, cntvct_el0; mrs x1, tpidr_el0; mrs x1, fpcr; dc zva, x0;
            // dc cvau, x0; dc civac, x0; ic ivau, x0; dsb ish; isb; fmov d0, x0; aese v0.16b, v0.16b; yield
            run(emulator, code, 0xd53b0021, 0xd53b00e1, 0xd53be041, 0xd53bd041, 0xd53b4401, 0xd50b7420,
                    0xd50b7b20, 0xd50b7e20, 0xd50b7520, 0xd5033b9f, 0xd5033fdf, 0x9e670000, 0x4e284800, 0xd503203f);
            assertNull(emulator.getBackend().getClass().getSimpleName(), emulator.getFailure());
            for (int instruction : new int[]{0xd5384240, 0xd5381000, 0xd5181000, 0xd538d080}) { // currentel, sctlr_el1 read and written, tpidr_el1
                run(emulator, code, instruction);
                assertNotNull(emulator.getBackend().getClass().getSimpleName() + " " + Integer.toHexString(instruction), emulator.getFailure());
            }
        });
    }

    @Test
    public void ofAnotherDevice() throws IOException {
        for (BackendFactory factory : factories()) {
            try (AndroidEmulator emulator = new AndroidARM64Emulator("test", null, Collections.singleton(factory)) {
                @Override
                protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svcMemory) {
                    return new ARM64SyscallHandler(svcMemory) {
                        @Override
                        protected long readIdRegister(int crm, int op2) {
                            return crm == 0 && op2 == 0 ? 0x511f8020 : super.readIdRegister(crm, op2);
                        }
                    };
                }
            }) {
                UnidbgPointer code = emulator.getMemory().mmap(emulator.getPageAlign(), UnicornConst.UC_PROT_ALL);
                assertEquals(0x511f8020, run(emulator, code, mrs(0, 0, 0)));
                assertTrue(run(emulator, code, mrs(6, 0, 0)) != 0);
            }
        }
    }

}
