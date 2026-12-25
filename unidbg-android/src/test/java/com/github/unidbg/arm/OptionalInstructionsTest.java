package com.github.unidbg.arm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.HypervisorFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;
import org.junit.Test;
import unicorn.UnicornConst;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Random;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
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
    private static final int PMULL2 = 0x4ee2e020; // which 32-bit code does not have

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
    public void crypto64() throws IOException {
        int[] instructions = Arrays.copyOf(CRYPTO64, CRYPTO64.length + 1);
        instructions[CRYPTO64.length] = PMULL2;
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

    /** frintn, frintp, frintm, frintz, frinta and frintx v0.8h, v1.8h: the CPU of unicorn2 has no arithmetic of half precision */
    @Test
    public void roundHalfPrecision() throws IOException {
        int[] instructions = {0x4e798820, 0x4ef98820, 0x4e799820, 0x4ef99820, 0x6e798820, 0x6e799820};
        String[] expected = {"2.0 2.0 -2.0 -2.0 0.0 -0.0 1.0 2.0", "2.0 3.0 -1.0 -2.0 1.0 -0.0 1.0 2.0", "1.0 2.0 -2.0 -3.0 0.0 -1.0 1.0 1.0",
                "1.0 2.0 -1.0 -2.0 0.0 -0.0 1.0 1.0", "2.0 3.0 -2.0 -3.0 0.0 -0.0 1.0 2.0", "2.0 2.0 -2.0 -2.0 0.0 -0.0 1.0 2.0"};
        byte[] input = random(SIZE64, 0);
        int[] values = {0x3e00, 0x4100, 0xbe00, 0xc100, 0x3400, 0xb400, 0x3c00, 0x3f00}; // 1.5 2.5 -1.5 -2.5 0.25 -0.25 1.0 1.75
        for (int i = 0; i < values.length; i++) {
            input[GENERAL64 + 16 + i * 2] = (byte) values[i];
            input[GENERAL64 + 16 + i * 2 + 1] = (byte) (values[i] >> 8);
        }
        List<BackendFactory> factories = new ArrayList<>(Collections.singletonList(new DynarmicFactory(false)));
        TestBackends.of(true).stream().filter(factory -> factory instanceof HypervisorFactory).forEach(factories::add);
        for (BackendFactory factory : factories) {
            byte[][] outputs = run(factory, true, input, instructions);
            for (int i = 0; i < instructions.length; i++) {
                StringBuilder rounded = new StringBuilder();
                for (int k = 0; k < 8; k++) {
                    int offset = GENERAL64 + k * 2;
                    rounded.append(k == 0 ? "" : " ").append(toFloat(outputs[i][offset] & 0xff | (outputs[i][offset + 1] & 0xff) << 8));
                }
                assertEquals(getName(factory, instructions[i]), expected[i], rounded.toString());
                assertArrayEquals(getName(factory, instructions[i]), Arrays.copyOfRange(input, GENERAL64 + 16, SIZE64), Arrays.copyOfRange(outputs[i], GENERAL64 + 16, SIZE64));
            }
        }
    }

    /** Of a normal number or zero */
    private static float toFloat(int half) {
        int sign = (half & 0x8000) << 16;
        return Float.intBitsToFloat((half & 0x7fff) == 0 ? sign : sign | ((half & 0x7fff) << 13) + ((127 - 15) << 23));
    }

}
