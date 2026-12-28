package com.github.unidbg.arm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Platform;
import org.apache.commons.io.IOUtils;
import org.junit.Test;
import unicorn.UnicornConst;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Random;

import static org.junit.Assert.assertTrue;

/**
 * The instructions on floating point numbers do with every backend what the CPU of unicorn2 does, with the exceptions that FPSR
 * collects. Only dynarmic takes the exceptions of the host on x86, which are others.
 */
public class FloatingPointTest {

    /** x2 to x15, then v0 to v31. FPCR is in x2 */
    private static final int GENERAL = 14 * 8;
    private static final int SIZE = GENERAL + 32 * 16;

    /** Round to nearest, up, down and to zero, then the default NaN, and the denormals of the other precisions as zero */
    private static final int[] CONTROLS = {0, 1 << 22, 2 << 22, 3 << 22, 1 << 25, 1 << 24};
    private static final int CASES = 40; // with each of them

    /**
     * Zeros, ones, infinities, quiet and signaling NaNs, the denormals and normal numbers at the ends of their ranges, ties, the ends
     * of the ranges of integers
     */
    private static final int[] HALF = {0, 0x8000, 0x3c00, 0xbc00, 0x7c00, 0xfc00, 0x7e00, 0xfe01, 0x7c01, 0xfd00, 1, 0x8001, 0x3ff, 0x83ff,
            0x400, 0x8400, 0x7bff, 0xfbff, 0x7800, 0x3800, 0x3e00, 0xc100, 0x3bff, 0x3c01, 0x6400, 0x67ff, 0x77ff, 0xf800};
    private static final int[] SINGLE = {0, 0x80000000, 0x3f800000, 0xbf800000, 0x7f800000, 0xff800000, 0x7fc00000, 0xffc00001, 0x7f800001, 0xffa00000,
            1, 0x80000001, 0x7fffff, 0x807fffff, 0x800000, 0x80800000, 0x7f7fffff, 0xff7fffff, 0x3f000000, 0x3fc00000, 0xc0200000, 0x3f7fffff,
            0x3f800001, 0x4b000000, 0x4b7fffff, 0x4effffff, 0x4f000000, 0xcf000000, 0x4f800000, 0x5f000000, 0xdf000000, 0x5f800000};
    private static final long[] DOUBLE = {0, 0x8000000000000000L, 0x3ff0000000000000L, 0xbff0000000000000L, 0x7ff0000000000000L, 0xfff0000000000000L,
            0x7ff8000000000000L, 0xfff8000000000001L, 0x7ff0000000000001L, 0xfff4000000000000L, 1, 0x8000000000000001L, 0xfffffffffffffL,
            0x800fffffffffffffL, 0x10000000000000L, 0x8010000000000000L, 0x7fefffffffffffffL, 0xffefffffffffffffL, 0x3fe0000000000000L,
            0x3ff8000000000000L, 0xc004000000000000L, 0x3fefffffffffffffL, 0x3ff0000000000001L, 0x4330000000000000L, 0x41dfffffffc00000L,
            0x41e0000000000000L, 0xc1e0000000000000L, 0x41f0000000000000L, 0x43e0000000000000L, 0xc3e0000000000000L, 0x43f0000000000000L};

    /**
     * The function goes on to the next registers and the next place for the results until it has done all: those are its arguments,
     * and how many there are. What an instruction does with the flags is in x5, and FPSR in x6.
     */
    private static int[] function(int instruction) {
        List<Integer> code = new ArrayList<>();
        code.add(0xaa0203f0); // mov x16, x2
        for (int store = 0; store < 2; store++) {
            int base = store << 5; // x0 or x1
            for (int t = 2; t < 16; t += 2) {
                code.add((store == 0 ? 0xa9400000 : 0xa9000000) | (t - 2) << 15 | (t + 1) << 10 | base | t); // ldp or stp
            }
            for (int t = 0; t < 32; t += 2) {
                code.add((store == 0 ? 0xad400000 : 0xad000000) | (GENERAL / 16 + t) << 15 | (t + 1) << 10 | base | t);
            }
            if (store == 0) {
                // msr fpcr, x2; msr fpsr, xzr; subs xzr, x3, x4; the instruction; mrs x5, nzcv; mrs x6, fpsr; msr fpcr, xzr
                code.addAll(Arrays.asList(0xd51b4402, 0xd51b443f, 0xeb04007f, instruction, 0xd53b4205, 0xd53b4426, 0xd51b441f));
            }
        }
        code.addAll(Arrays.asList(0x91000000 | SIZE << 10, 0x91000021 | SIZE << 10, 0xf1000610)); // add x0, x0, #SIZE; add x1, x1, #SIZE; subs x16, x16, #1
        code.add(0x54000001 | (1 - code.size() & 0x7ffff) << 5); // b.ne to the second instruction
        code.add(0xd65f03c0);
        return code.stream().mapToInt(Integer::intValue).toArray();
    }

    /**
     * @return the registers after each instruction and each case
     */
    private static byte[][] run(BackendFactory factory, int[] instructions, byte[] input) throws IOException {
        try (AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
            UnidbgPointer code = emulator.getMemory().mmap(emulator.getPageSize() * 16, UnicornConst.UC_PROT_ALL);
            UnidbgPointer data = emulator.getMemory().mmap(input.length, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
            UnidbgPointer output = emulator.getMemory().mmap(input.length, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
            data.write(input);
            byte[][] outputs = new byte[instructions.length][];
            for (int i = 0; i < instructions.length; i++) {
                int[] function = function(instructions[i]);
                code.write(i * 0x100L, function, 0, function.length);
                Module.emulateFunction(emulator, code.peer + i * 0x100L, data, output, input.length / SIZE);
                outputs[i] = emulator.getFailure() == null ? output.getByteArray(0, input.length) : new byte[input.length];
            }
            return outputs;
        }
    }

    /**
     * @param size of the numbers in bytes
     */
    private static byte[] createInput(int size) {
        Random random = new Random(0);
        ByteBuffer input = ByteBuffer.allocate(CONTROLS.length * CASES * SIZE).order(ByteOrder.LITTLE_ENDIAN);
        for (int control : CONTROLS) {
            for (int i = 0; i < CASES; i++) {
                input.putLong(control);
                input.putLong(random.nextLong() >> random.nextInt(64)); // the integer that some take, of any size
                input.putLong(input.getLong(input.position() - 8) + random.nextInt(3) - 1); // for the flags
                while (input.position() % SIZE != GENERAL) {
                    input.putLong(random.nextLong());
                }
                do {
                    boolean special = random.nextBoolean();
                    if (size == 2) {
                        input.putShort((short) (special ? HALF[random.nextInt(HALF.length)] : random.nextInt()));
                    } else if (size == 4) {
                        input.putInt(special ? SINGLE[random.nextInt(SINGLE.length)] : random.nextInt());
                    } else {
                        input.putLong(special ? DOUBLE[random.nextInt(DOUBLE.length)] : random.nextLong());
                    }
                } while (input.position() % SIZE != 0);
            }
        }
        return input.array();
    }

    /** The arithmetic of ARMv8.2, which the libraries for arm64e use without asking the CPU */
    @Test
    public void halfPrecision() throws IOException {
        compare("/arm/half_precision.txt", 2);
    }

    @Test
    public void singlePrecision() throws IOException {
        compare("/arm/single_precision.txt", 4);
    }

    @Test
    public void doublePrecision() throws IOException {
        compare("/arm/double_precision.txt", 8);
    }

    private static void compare(String resource, int size) throws IOException {
        List<String> lines;
        try (InputStream stream = Objects.requireNonNull(FloatingPointTest.class.getResourceAsStream(resource))) {
            lines = IOUtils.readLines(stream, StandardCharsets.UTF_8); // the code of an instruction, then the instruction
        }
        int[] instructions = lines.stream().mapToInt(line -> Integer.parseUnsignedInt(line.substring(0, 8), 16)).toArray();
        byte[] input = createInput(size);
        byte[][] expected = run(new Unicorn2Factory(false), instructions, input);
        List<String> differences = new ArrayList<>();
        for (BackendFactory factory : TestBackends.of(true)) {
            if (size == 2 && !TestBackends.hasFeature(factory, "asimdhp")) {
                continue;
            }
            byte[][] outputs = run(factory, instructions, input);
            boolean exceptions = !(factory instanceof DynarmicFactory && Platform.isIntel());
            for (int i = 0; i < instructions.length; i++) {
                String name = factory.getClass().getSimpleName() + ": " + lines.get(i);
                findDifference(name, size, exceptions, input, expected[i], outputs[i], differences);
            }
        }
        assertTrue(String.join("\n", differences), differences.isEmpty());
    }

    /** Adds the first case that is different */
    private static void findDifference(String name, int size, boolean exceptions, byte[] input, byte[] expected, byte[] actual, List<String> differences) {
        ByteBuffer in = ByteBuffer.wrap(input).order(ByteOrder.LITTLE_ENDIAN);
        ByteBuffer right = ByteBuffer.wrap(expected).order(ByteOrder.LITTLE_ENDIAN), wrong = ByteBuffer.wrap(actual).order(ByteOrder.LITTLE_ENDIAN);
        for (int offset = 0; offset < expected.length; offset += 8) {
            if (right.getLong(offset) != wrong.getLong(offset) && (exceptions || offset % SIZE != 4 * 8)) { // that of x6
                int registers = offset - offset % SIZE;
                StringBuilder difference = new StringBuilder(name).append(" with fpcr=").append(Long.toHexString(in.getLong(registers))).append(" x3=").append(Long.toHexString(in.getLong(registers + 8)));
                for (int i = 0; i < 4; i++) {
                    difference.append(" v").append(i).append('=').append(toString(in, registers + GENERAL + i * 16, size));
                }
                difference.append(" makes v0=").append(toString(wrong, registers + GENERAL, size)).append(" and not ").append(toString(right, registers + GENERAL, size));
                for (int i : new int[]{3, 5, 6}) {
                    int x = registers + (i - 2) * 8;
                    if (right.getLong(x) != wrong.getLong(x)) {
                        difference.append(", x").append(i).append('=').append(Long.toHexString(wrong.getLong(x))).append(" and not ").append(Long.toHexString(right.getLong(x)));
                    }
                }
                differences.add(difference.toString());
                return;
            }
        }
    }

    /**
     * @return the elements of a vector, the first one first
     */
    private static String toString(ByteBuffer buffer, int offset, int size) {
        StringBuilder elements = new StringBuilder();
        for (int i = 0; i < 16; i += size) {
            elements.append(i == 0 ? "" : ",");
            for (int k = size - 1; k >= 0; k--) {
                elements.append(String.format("%02x", buffer.get(offset + i + k)));
            }
        }
        return elements.toString();
    }

}
