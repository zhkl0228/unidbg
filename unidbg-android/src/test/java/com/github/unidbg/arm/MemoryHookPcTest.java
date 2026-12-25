package com.github.unidbg.arm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.arm.backend.WriteHook;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.Test;
import unicorn.Arm64Const;
import unicorn.ArmConst;
import unicorn.UnicornConst;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertEquals;

/**
 * A pc a read or write hook writes is taken after the instruction, which makes its other accesses and writes its
 * registers.
 */
public class MemoryHookPcTest {

    private static final int DATA = 0x800;

    /** mov x0, #0; ret */
    private static final int[] SKIPPED64 = {0xd2800000, 0xd65f03c0};
    /** mov r0, #0; bx lr */
    private static final int[] SKIPPED32 = {0xe3a00000, 0xe12fff1e};
    /** movs r0, #0; bx lr */
    private static final int[] SKIPPED_THUMB = {0x47702000};

    /** Sets the pc behind the instruction that follows the one that makes the access. */
    private static class Mover implements ReadHook, WriteHook {
        final int register;
        final long pc;
        int hits;
        Mover(boolean is64Bit, long pc) {
            this.register = is64Bit ? Arm64Const.UC_ARM64_REG_PC : ArmConst.UC_ARM_REG_PC;
            this.pc = pc;
        }
        @Override
        public void hook(Backend backend, long address, int size, Object user) {
            hits++;
            backend.reg_write(register, pc);
        }
        @Override
        public void hook(Backend backend, long address, int size, long value, Object user) {
            hook(backend, address, size, user);
        }
        @Override
        public void onAttach(UnHook unHook) {
        }
        @Override
        public void detach() {
        }
    }

    private boolean is64Bit;
    private int thumb;
    private int offset; // of the data in its page
    private boolean write;
    private boolean traced;
    private int[] instructions;

    /**
     * The instructions get the address of the data in the second register, and two values of the pointer size, 0x11 and
     * 0x22, are there. The first register holds 0x33 before and the third one 0x44.
     *
     * @param hits   how many accesses the hook sees
     * @param first  the value to return, 0 when the pc is not taken
     * @param second what the third register holds after
     * @param moved  how far the second register moves
     * @param data   the values in memory after
     */
    private void check(int hits, int first, int second, int moved, int... data) throws IOException {
        int[] skipped = is64Bit ? SKIPPED64 : thumb == 0 ? SKIPPED32 : SKIPPED_THUMB;
        int size = is64Bit ? 8 : 4;
        int[] code = Arrays.copyOf(instructions, instructions.length + skipped.length);
        System.arraycopy(skipped, 0, code, instructions.length, skipped.length);
        for (BackendFactory factory : TestBackends.of(is64Bit)) {
            AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
            try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
                Backend backend = emulator.getBackend();
                String name = backend.getClass().getSimpleName();
                UnidbgPointer pointer = emulator.getMemory().mmap(0x1000, UnicornConst.UC_PROT_ALL);
                pointer.write(0, code, 0, code.length);
                UnidbgPointer memory = UnidbgPointer.pointer(emulator, pointer.peer + DATA + offset);
                memory.setInt(0, 0x11);
                memory.setInt(size, 0x22);
                int end = instructions.length * 4;
                int step = thumb == 0 ? 4 : 2;
                Mover mover = new Mover(is64Bit, pointer.peer + end + step + thumb);
                if (write) {
                    backend.hook_add_new((WriteHook) mover, memory.peer, memory.peer + size * 2L - 1, null);
                } else {
                    backend.hook_add_new((ReadHook) mover, memory.peer, memory.peer + size * 2L - 1, null);
                }
                List<Long> executed = new ArrayList<>();
                if (traced) {
                    trace(backend, pointer, code.length * 4, executed);
                }
                assertEquals(name, first, Module.emulateFunction(emulator, pointer.peer + thumb, 0x33, memory, 0x44).intValue());
                assertEquals(name, hits, mover.hits);
                assertEquals(name, second, backend.reg_read(is64Bit ? Arm64Const.UC_ARM64_REG_X2 : ArmConst.UC_ARM_REG_R2).intValue());
                assertEquals(name, (int) memory.peer + moved, backend.reg_read(is64Bit ? Arm64Const.UC_ARM64_REG_X1 : ArmConst.UC_ARM_REG_R1).intValue());
                for (int i = 0; i < data.length; i++) {
                    assertEquals(name, data[i], memory.getInt((long) i * size));
                }
                if (traced) {
                    List<Long> expected = new ArrayList<>();
                    for (long i = 0; i < end; i += 4) {
                        expected.add(i);
                    }
                    expected.add((long) end + step);
                    assertEquals(name, expected, executed);
                }
            }
        }
    }

    private static void trace(Backend backend, UnidbgPointer code, int size, List<Long> executed) {
        backend.hook_add_new(new CodeHook() {
            @Override
            public void hook(Backend backend, long address, int size, Object user) {
                executed.add(address - code.peer);
            }
            @Override
            public void onAttach(UnHook unHook) {
            }
            @Override
            public void detach() {
            }
        }, code.peer, code.peer + size - 1, null);
    }

    private void load(boolean is64Bit, int thumb, int... instructions) {
        this.is64Bit = is64Bit;
        this.thumb = thumb;
        this.instructions = instructions;
        this.write = false;
    }

    private void store(boolean is64Bit, int thumb, int... instructions) {
        load(is64Bit, thumb, instructions);
        this.write = true;
    }

    @Test
    public void ldm32() throws IOException {
        load(false, 0, 0xe8b10005); // ldm r1!, {r0, r2}
        check(2, 0x11, 0x22, 8);
    }

    @Test
    public void stm32() throws IOException {
        store(false, 0, 0xe8a10005); // stm r1!, {r0, r2}
        check(2, 0x33, 0x44, 8, 0x33, 0x44);
    }

    /** The kernel does it on a device, as the CPU cannot. */
    @Test
    public void unalignedLdm32() throws IOException {
        offset = 2;
        load(false, 0, 0xe8b10005); // ldm r1!, {r0, r2}
        check(2, 0x11, 0x22, 8);
    }

    @Test
    public void unalignedStm32() throws IOException {
        offset = 2;
        store(false, 0, 0xe8a10005); // stm r1!, {r0, r2}
        check(2, 0x33, 0x44, 8, 0x33, 0x44);
    }

    @Test
    public void ldrex32() throws IOException {
        load(false, 0, 0xe1910f9f); // ldrex r0, [r1]
        check(1, 0x11, 0x44, 0);
    }

    @Test
    public void strex32() throws IOException {
        store(false, 0, 0xe1913f9f, 0xe1810f92); // ldrex r3, [r1]; strex r0, r2, [r1]
        check(1, 0, 0x44, 0, 0x44, 0x22);
    }

    @Test
    public void ldrdThumb() throws IOException {
        load(false, 1, 0x0202e8f1); // ldrd r0, r2, [r1], #8
        check(2, 0x11, 0x22, 8);
    }

    @Test
    public void strdThumb() throws IOException {
        store(false, 1, 0x0202e8e1); // strd r0, r2, [r1], #8
        check(2, 0x33, 0x44, 8, 0x33, 0x44);
    }

    @Test
    public void ldp64() throws IOException {
        load(true, 0, 0xa8c10820); // ldp x0, x2, [x1], #16
        check(2, 0x11, 0x22, 16);
    }

    @Test
    public void stp64() throws IOException {
        store(true, 0, 0xa8810820); // stp x0, x2, [x1], #16
        check(2, 0x33, 0x44, 16, 0x33, 0x44);
    }

    @Test
    public void ldxr64() throws IOException {
        load(true, 0, 0xc85f7c20); // ldxr x0, [x1]
        check(1, 0x11, 0x44, 0);
    }

    @Test
    public void stxr64() throws IOException {
        store(true, 0, 0xc85f7c23, 0xc8007c22); // ldxr x3, [x1]; stxr w0, x2, [x1]
        check(1, 0, 0x44, 0, 0x44, 0x22);
    }

    /** A code hook sees the instruction at the pc written. */
    @Test
    public void traced32() throws IOException {
        traced = true;
        ldm32();
        stm32();
        strex32();
        ldrdThumb();
        unalignedLdm32();
    }

    @Test
    public void traced64() throws IOException {
        traced = true;
        ldp64();
        stp64();
        stxr64();
    }

}
