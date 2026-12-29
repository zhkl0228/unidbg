package com.github.unidbg.arm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.ReplayableCodeHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.arm.backend.WriteHook;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;
import org.junit.Test;
import unicorn.Arm64Const;
import unicorn.UnicornConst;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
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
     * @return what each function leaves
     */
    private static byte[][] run(BackendFactory factory, boolean is64Bit, byte[] input, int... instructions) throws IOException {
        AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
        try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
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
                for (int i = 0; i < instructions.length; i++) {
                    assertArrayEquals(getName(factory, instructions[i]), expected[i], outputs[i]);
                }
            }
        }
    }

    /** Of the memory at x1, with x2 and x3 for Rs, x4 and x5 for Rt: each size of each instruction */
    private static int[] loadsAndStores() {
        List<Integer> instructions = new ArrayList<>();
        for (int size = 0; size < 4; size++) {
            for (int operation = 0; operation <= 8; operation++) { // ldaddal to lduminal, swpal
                instructions.add(0x38e20024 | size << 30 | operation << 12);
            }
            instructions.add(0x3822003f | size << 30); // stadd
            instructions.add(0x08e2fc24 | size << 30); // casal
            instructions.add(0x38bfc024 | size << 30); // ldapr
            instructions.add(0x19008024 | size << 30); // stlur x4, [x1, #8]
            instructions.add(0x19408024 | size << 30); // ldapur x4, [x1, #8]
        }
        instructions.addAll(Arrays.asList(0x19808024, 0x19c08024, 0x59808024, 0x59c08024, 0x99808024)); // ldapurs
        instructions.addAll(Arrays.asList(0x0862fc24, 0x4862fc24)); // caspal
        return instructions.stream().mapToInt(Integer::intValue).toArray();
    }

    /**
     * @return the registers and the memory after each instruction, with what the hooks of the memory were told, or why it failed
     */
    private static List<String> runLoadsAndStores(BackendFactory factory, int[] instructions, boolean equal, boolean hook, boolean readOnly) throws IOException {
        List<String> results = new ArrayList<>();
        try (AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
            UnidbgPointer code = emulator.getMemory().mmap(emulator.getPageSize() * 4, UnicornConst.UC_PROT_ALL);
            UnidbgPointer data = emulator.getMemory().mmap(emulator.getPageSize(), UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
            UnidbgPointer memory = emulator.getMemory().mmap(emulator.getPageSize(), UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
            byte[] registers = random(32, 1);
            byte[] before = random(32, 2);
            if (equal) { // for the comparison of cas and casp
                System.arraycopy(before, 0, registers, 0, 16);
            }
            StringBuilder accesses = new StringBuilder();
            if (hook) {
                emulator.getBackend().hook_add_new(new ReadHook() {
                    @Override
                    public void hook(Backend backend, long address, int size, Object user) {
                        accesses.append(" r").append(address - memory.peer).append(':').append(size);
                    }
                    @Override
                    public void onAttach(UnHook unHook) {
                    }
                    @Override
                    public void detach() {
                    }
                }, memory.peer, memory.peer + 31, null);
                emulator.getBackend().hook_add_new(new WriteHook() {
                    @Override
                    public void hook(Backend backend, long address, int size, long value, Object user) {
                        long mask = size == 8 ? -1L : (1L << size * 8) - 1;
                        accesses.append(" w").append(address - memory.peer).append(':').append(size).append('=').append(Long.toHexString(value & mask));
                    }
                    @Override
                    public void onAttach(UnHook unHook) {
                    }
                    @Override
                    public void detach() {
                    }
                }, memory.peer, memory.peer + 31, null);
            }
            memory.write(before);
            if (readOnly) {
                emulator.getBackend().mem_protect(memory.peer, emulator.getPageSize(), UnicornConst.UC_PROT_READ);
            }
            for (int i = 0; i < instructions.length; i++) {
                // ldp x2, x3, [x0]; ldp x4, x5, [x0, #16]; stp x2, x3, [x0]; stp x4, x5, [x0, #16]; mov x0, #7; ret
                int[] function = {0xa9400c02, 0xa9411404, instructions[i], 0xa9000c02, 0xa9011404, 0xd28000e0, 0xd65f03c0};
                code.write(i * 0x40L, function, 0, function.length);
                data.write(registers);
                if (!readOnly) {
                    memory.write(before);
                }
                accesses.setLength(0);
                Number result = Module.emulateFunction(emulator, code.peer + i * 0x40L, data, memory);
                Throwable failure = emulator.getFailure();
                results.add(Integer.toHexString(instructions[i]) + " " + (failure == null ? result : failure.getClass().getSimpleName()) + " " +
                        Arrays.toString(data.getByteArray(0, 32)) + " " + Arrays.toString(memory.getByteArray(0, 32)) + accesses);
            }
        }
        return results;
    }

    /** The atomic memory operations, and what loads and stores in order: the CPU of a Raspberry Pi 4 has none of them */
    @Test
    public void loadsAndStores64() throws IOException {
        int[] instructions = loadsAndStores();
        for (int mode = 0; mode < 6; mode++) {
            boolean equal = (mode & 1) != 0, hook = (mode & 2) != 0, readOnly = mode >= 4;
            List<String> expected = runLoadsAndStores(new Unicorn2Factory(false), instructions, equal, hook, readOnly);
            for (BackendFactory factory : TestBackends.of(true)) {
                List<String> results = runLoadsAndStores(factory, instructions, equal, hook, readOnly);
                for (int i = 0; i < instructions.length; i++) {
                    assertEquals(getName(factory, instructions[i]) + " mode " + mode, expected.get(i), results.get(i));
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

    /** Counts to x1, and mixes what the instructions make into x4 and v0 on the way */
    private static final int[] LOOP = {
            0xaa1e03e9, // mov x9, x30
            0xad408400, // ldp q0, q1, [x0, #16]
            0xd2800022, // mov x2, #1
            0xd2800004, // mov x4, #0
            0x10000168, // adr x8, the function below
            0xf8e20003, // ldaddal x2, x3, [x0]
            0x8b030084, // add x4, x4, x3
            0x4e284820, // aese v0.16b, v1.16b
            0x4e286800, // aesmc v0.16b, v0.16b
            0xd63f091f, // blraaz x8
            0xf1000421, // subs x1, x1, #1
            0x54ffff41, // b.ne to ldaddal
            0x3d800400, // str q0, [x0, #16]
            0xaa0403e0, // mov x0, x4
            0xd65f0120, // ret x9
            0xca010084, // eor x4, x4, x1
            0xd65f0bff, // retaa
    };

    /**
     * @param hook of the code, null for the run to be interrupted all the time
     * @return the memory after the loop
     */
    private static byte[] runLoop(BackendFactory factory, int count, CodeHook hook) throws IOException, InterruptedException {
        try (AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
            UnidbgPointer code = emulator.getMemory().mmap(emulator.getPageSize(), UnicornConst.UC_PROT_ALL);
            UnidbgPointer data = emulator.getMemory().mmap(emulator.getPageSize(), UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
            code.write(0, LOOP, 0, LOOP.length);
            data.write(16, random(32, 3), 0, 32);
            AtomicBoolean done = new AtomicBoolean();
            Thread interrupter = new Thread(() -> {
                while (!done.get()) {
                    emulator.getBackend().emu_interrupt();
                    try {
                        TimeUnit.MICROSECONDS.sleep(20);
                    } catch (InterruptedException e) {
                        throw new IllegalStateException(e);
                    }
                }
            });
            if (hook == null) {
                interrupter.start();
            } else {
                emulator.getBackend().hook_add_new(hook, code.peer, code.peer + LOOP.length * 4L - 4, code.peer);
            }
            Number result;
            try {
                result = Module.emulateFunction(emulator, code.peer, data, count);
            } finally {
                done.set(true);
                interrupter.join();
            }
            assertNull(factory.getClass().getSimpleName(), emulator.getFailure());
            data.setLong(8, result.longValue());
            return data.getByteArray(0, 48);
        }
    }

    /** The registers are those of the code whenever another thread has it leave */
    @Test
    public void interrupted() throws IOException, InterruptedException {
        byte[] expected = runLoop(new Unicorn2Factory(false), 200000, new Trace());
        for (BackendFactory factory : TestBackends.of(true)) {
            assertArrayEquals(factory.getClass().getSimpleName(), expected, runLoop(factory, 200000, null));
        }
    }

    /** Where each instruction is, with what is in x4 before it */
    private static class Trace implements CodeHook {
        private final List<String> steps = new ArrayList<>();
        @Override
        public void hook(Backend backend, long address, int size, Object user) {
            if (steps.size() < 100) {
                steps.add(address - (Long) user + " x4=" + Long.toHexString(backend.reg_read(Arm64Const.UC_ARM64_REG_X4).longValue()));
            }
        }
        @Override
        public void onAttach(UnHook unHook) {
        }
        @Override
        public void detach() {
        }
    }

    private static class ReplayableTrace extends Trace implements ReplayableCodeHook {
    }

    /** A code hook sees each of them once, as any other instruction */
    @Test
    public void steps() throws IOException, InterruptedException {
        Trace expected = new Trace();
        byte[] memory = runLoop(new Unicorn2Factory(false), 3, expected);
        for (BackendFactory factory : TestBackends.of(true)) {
            for (Trace trace : new Trace[]{new Trace(), new ReplayableTrace()}) {
                String name = factory.getClass().getSimpleName() + " " + trace.getClass().getSimpleName();
                assertArrayEquals(name, memory, runLoop(factory, 3, trace));
                assertEquals(name, expected.steps, trace.steps);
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
