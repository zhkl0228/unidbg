package com.github.unidbg.arm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.pointer.UnidbgPointer;
import keystone.Keystone;
import keystone.KeystoneArchitecture;
import keystone.KeystoneMode;
import org.junit.Test;
import unicorn.Arm64Const;
import unicorn.ArmConst;

import java.io.IOException;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * The counters of the generic timer, which user code reads without a system call.
 */
public class CounterTest {

    private static final int EMULATED_FREQUENCY = 62500000;

    private static long run(AndroidEmulator emulator, UnidbgPointer code, String instruction) {
        boolean is64Bit = emulator.is64Bit();
        try (Keystone keystone = new Keystone(is64Bit ? KeystoneArchitecture.Arm64 : KeystoneArchitecture.Arm, is64Bit ? KeystoneMode.LittleEndian : KeystoneMode.Arm)) {
            code.write(keystone.assemble(instruction + (is64Bit ? "; ret" : "; bx lr")).getMachineCode());
        }
        emulator.getBackend().removeJitCodeCache(code.peer, code.peer + 8);
        Backend backend = emulator.getBackend();
        backend.reg_write(is64Bit ? Arm64Const.UC_ARM64_REG_X1 : ArmConst.UC_ARM_REG_R1, 0);
        long low = Module.emulateFunction(emulator, code.peer).longValue();
        return is64Bit ? low : low & 0xffffffffL | backend.reg_read(ArmConst.UC_ARM_REG_R1).longValue() << 32;
    }

    private static void check(boolean is64Bit, String frequency, String... counters) throws IOException, InterruptedException {
        for (BackendFactory factory : TestBackends.of(is64Bit)) {
            AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
            try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
                UnidbgPointer code = emulator.getMemory().mmap(emulator.getPageSize(), 7);
                long ticksPerSecond = run(emulator, code, frequency);
                if (factory instanceof Unicorn2Factory || factory instanceof DynarmicFactory) { // others have the timer of the machine
                    assertEquals(EMULATED_FREQUENCY, ticksPerSecond);
                }
                for (String counter : counters) {
                    long before = System.nanoTime();
                    long start = run(emulator, code, counter);
                    long after = System.nanoTime();
                    TimeUnit.MILLISECONDS.sleep(20); // which may be less on Windows
                    double least = (System.nanoTime() - after) / 1e9;
                    long ticks = run(emulator, code, counter) - start;
                    double most = (System.nanoTime() - before) / 1e9;
                    assertTrue(counter + ": " + ticks + ", " + least + " to " + most, ticks >= least * ticksPerSecond - 1 && ticks <= most * ticksPerSecond + 1);
                }
            }
        }
    }

    @Test
    public void counters32() throws IOException, InterruptedException {
        check(false, "mrc p15, #0, r0, c14, c0, #0", "mrrc p15, #0, r0, r1, c14", "mrrc p15, #1, r0, r1, c14");
    }

    @Test
    public void counters64() throws IOException, InterruptedException {
        check(true, "mrs x0, cntfrq_el0", "mrs x0, cntpct_el0", "mrs x0, cntvct_el0");
    }
}
