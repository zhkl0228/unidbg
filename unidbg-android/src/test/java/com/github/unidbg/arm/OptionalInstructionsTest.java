package com.github.unidbg.arm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;
import org.junit.Test;
import unicorn.UnicornConst;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.stream.IntStream;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;

/**
 * Instructions that ARMv8.0 leaves to the CPU. The one of a Raspberry Pi 4 has none of them, where a backend that has the
 * host run the code of the guest needs another way.
 */
public class OptionalInstructionsTest {

    /** Of v0, v1 and v2 */
    private static final String[] CRYPTO = {"aese", "aesd", "aesmc", "aesimc", "pmull", "sha1c", "sha1p", "sha1m", "sha1h", "sha1su0",
            "sha1su1", "sha256h", "sha256h2", "sha256su0", "sha256su1"};
    private static final int[] CRYPTO64 = {0x4e284820, 0x4e285820, 0x4e286820, 0x4e287820, 0x0ee2e020, 0x5e020020, 0x5e021020, 0x5e022020, 0x5e280820, 0x5e023020,
            0x5e281820, 0x5e024020, 0x5e025020, 0x5e282820, 0x5e026020};
    private static final int[] CRYPTO32 = {0xf3b00302, 0xf3b00342, 0xf3b00382, 0xf3b003c2, 0xf2a20e04, 0xf2020c44, 0xf2120c44, 0xf2220c44, 0xf3b902c2, 0xf2320c44,
            0xf3ba0382, 0xf3020c44, 0xf3120c44, 0xf3ba03c2, 0xf3220c44};
    /** pmull2, and sqrdmlah and sqrdmlsh of each form, which 32-bit code does not have */
    private static final int[] ONLY64 = {0x4ee2e020, 0x2e428420, 0x6f52d820, 0x6e428c20, 0x7e428c20, 0x7f72d820, 0x6e828420, 0x2fa2f820, 0x7e828420, 0x7fa2f020};

    /** x2 to x15, then v0 to v31 */
    private static final int GENERAL64 = 14 * 8;
    private static final int SIZE64 = GENERAL64 + 32 * 16;

    /** d0 to d31 */
    private static final int SIZE32 = 32 * 8;

    /**
     * Runs the instruction with every register in use: the function has them from the first argument and leaves them at the
     * second one, with the flags as they were before the instruction in x5.
     */
    private static int[] function64(int instruction) {
        List<Integer> code = new ArrayList<>();
        for (int store = 0; store < 2; store++) {
            int base = store << 5; // x0 or x1
            for (int t = 2; t < 16; t += 2) {
                code.add((store == 0 ? 0xa9400000 : 0xa9000000) | (t - 2) << 15 | (t + 1) << 10 | base | t); // ldp or stp
            }
            for (int t = 0; t < 32; t += 2) {
                code.add((store == 0 ? 0xad400000 : 0xad000000) | (GENERAL64 / 16 + t) << 15 | (t + 1) << 10 | base | t);
            }
            if (store == 0) {
                code.addAll(Arrays.asList(0xeb040063, instruction, 0xd53b4205)); // subs x3, x3, x4; mrs x5, nzcv
            }
        }
        code.add(0xd65f03c0);
        return code.stream().mapToInt(Integer::intValue).toArray();
    }

    private static int[] function32(int instruction) {
        // vldmia r0!, {d0-d15}; vldmia r0, {d16-d31}; vstmia r1!, {d0-d15}; vstmia r1, {d16-d31}; bx lr
        return new int[]{0xecb00b20, 0xecd00b20, instruction, 0xeca10b20, 0xecc10b20, 0xe12fff1e};
    }

    /**
     * @return what each function leaves, null when code of the backend cannot use the instructions for cryptography
     */
    private static byte[][] run(BackendFactory factory, boolean is64Bit, byte[] input, int... instructions) throws IOException {
        AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
        try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
            if (!emulator.getBackend().hasCryptoInstructions()) {
                return null;
            }
            UnidbgPointer code = emulator.getMemory().mmap(emulator.getPageSize() * 4, UnicornConst.UC_PROT_ALL);
            UnidbgPointer data = emulator.getMemory().mmap(emulator.getPageSize(), UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
            data.write(input);
            Pointer output = data.share(0x800);
            byte[][] outputs = new byte[instructions.length][];
            for (int i = 0; i < instructions.length; i++) {
                int[] function = is64Bit ? function64(instructions[i]) : function32(instructions[i]);
                code.write(i * 0x200L, function, 0, function.length);
                Module.emulateFunction(emulator, code.peer + i * 0x200L, data, output);
                assertNull(getName(factory, instructions[i]), emulator.getFailure());
                outputs[i] = output.getByteArray(0, input.length);
            }
            return outputs;
        }
    }

    private static String getName(BackendFactory factory, int instruction) {
        return factory.getClass().getSimpleName() + " " + Integer.toHexString(instruction);
    }

    private static byte[] random(int size, int seed) {
        byte[] bytes = new byte[size];
        new Random(seed).nextBytes(bytes);
        return bytes;
    }

    /** unicorn2 has them in software on any host */
    @Test
    public void vectors64() throws IOException {
        int[] instructions = IntStream.concat(Arrays.stream(CRYPTO64), Arrays.stream(ONLY64)).toArray();
        for (int seed = 0; seed < 3; seed++) {
            byte[] input = random(SIZE64, seed);
            byte[][] expected = run(new Unicorn2Factory(false), true, input, instructions);
            for (BackendFactory factory : TestBackends.of(true)) {
                byte[][] outputs = run(factory, true, input, instructions);
                for (int i = 0; outputs != null && i < instructions.length; i++) {
                    assertArrayEquals(getName(factory, instructions[i]), expected[i], outputs[i]);
                }
            }
        }
    }

    /**
     * The libraries for arm64e sign their pointers and check them. For a program that is made for arm64 the keys are turned off, and
     * the pointers stay as they are. PACGA has no such switch, and makes a signature that depends on the CPU.
     */
    @Test
    public void pointerAuthentication() throws IOException {
        int[] function = {
                0xd503237f, // pacibsp
                0xa9bf7bfd, // stp x29, x30, [sp, #-16]!
                0xa9400c02, // ldp x2, x3, [x0]
                0xaa0203e4, // mov x4, x2
                0xdac10064, // pacia x4, x3
                0xf9000804, // str x4, [x0, #16]
                0xdac11064, // autia x4, x3
                0xdac10c64, // pacdb x4, x3
                0xdac11c64, // autdb x4, x3
                0xdac143e4, // xpaci x4
                0xf9000c04, // str x4, [x0, #24]
                0xf8200404, // ldraa x4, [x0]
                0xf9001004, // str x4, [x0, #32]
                0x9ac33045, // pacga x5, x2, x3
                0xf9001405, // str x5, [x0, #40]
                0x100000a8, // adr x8, #20
                0xd73f0903, // blraa x8, x3
                0xf9001805, // str x5, [x0, #48]
                0xa8c17bfd, // ldp x29, x30, [sp], #16
                0xd65f0fff, // retab
                0xd503233f, // paciasp
                0x9ac33045, // pacga x5, x2, x3
                0xd65f0bff, // retaa
        };
        for (BackendFactory factory : TestBackends.of(true)) {
            if (!TestBackends.hasFeature(factory, "pacg")) {
                continue;
            }
            try (AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
                UnidbgPointer code = emulator.getMemory().mmap(emulator.getPageSize(), UnicornConst.UC_PROT_ALL);
                UnidbgPointer data = emulator.getMemory().mmap(emulator.getPageSize(), UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
                code.write(0, function, 0, function.length);
                data.setLong(0, data.peer);
                data.setLong(8, 0x123456789abcdefL);
                Module.emulateFunction(emulator, code.peer, data);
                String name = factory.getClass().getSimpleName();
                assertNull(name, emulator.getFailure());
                assertArrayEquals(name, new long[]{data.peer, data.peer, data.peer}, data.getLongArray(16, 3));
                long signature = data.getLong(40);
                assertNotEquals(name, 0, signature);
                assertEquals(name, 0, (int) signature);
                assertEquals(name, signature, data.getLong(48));
            }
        }
    }

    /** The 32-bit CPU of unicorn2 is one of ARMv7, which does not have them: they do the same as in 64-bit code */
    @Test
    public void crypto32() throws IOException {
        for (int seed = 0; seed < 3; seed++) {
            byte[] input = random(SIZE32, seed);
            byte[] input64 = new byte[SIZE64];
            System.arraycopy(input, 0, input64, GENERAL64, SIZE32);
            byte[][] expected = run(new Unicorn2Factory(false), true, input64, CRYPTO64);
            byte[][] outputs = run(new DynarmicFactory(false), false, input, CRYPTO32);
            for (int i = 0; i < CRYPTO32.length; i++) {
                assertArrayEquals(CRYPTO[i], Arrays.copyOfRange(expected[i], GENERAL64, GENERAL64 + SIZE32), outputs[i]);
            }
        }
    }

}
