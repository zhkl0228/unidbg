package com.github.unidbg.arm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.ReplayableCodeHook;
import com.github.unidbg.arm.backend.ReplayableReadHook;
import com.github.unidbg.arm.backend.ReplayableWriteHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.arm.backend.WriteHook;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.Test;
import unicorn.Arm64Const;
import unicorn.ArmConst;
import unicorn.UnicornConst;

import java.io.IOException;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

/**
 * The read and write hooks see the accesses of loads and stores as unicorn2 reports them: their order, addresses, sizes
 * and values, whether a hook acts on them or only looks, when a backend may record the accesses.
 */
public class MemoryHookTest {

    private static final Map<String, int[]> ARM = new LinkedHashMap<>();
    private static final Map<String, int[]> THUMB = new LinkedHashMap<>();
    private static final Map<String, int[]> A64 = new LinkedHashMap<>();

    static {
        ARM.put("ldr r4, [r1]", new int[]{0xe5914000});
        ARM.put("ldrb r4, [r1, #1]", new int[]{0xe5d14001});
        ARM.put("ldrh r4, [r1, #2]", new int[]{0xe1d140b2});
        ARM.put("ldrsb r4, [r1, #3]", new int[]{0xe1d140d3});
        ARM.put("ldrsh r4, [r1, #-6]", new int[]{0xe15140f6});
        ARM.put("ldr r4, [r1], #4", new int[]{0xe4914004});
        ARM.put("ldr r4, [r1, #-4]!", new int[]{0xe5314004});
        ARM.put("ldr r4, [r1, r2]", new int[]{0xe7914002});
        ARM.put("ldr r4, [r1, -r2, asr #1]", new int[]{0xe71140c2});
        ARM.put("ldrb r4, [r1], r2, lsl #1", new int[]{0xe6d14082});
        ARM.put("ldrsh r4, [r1, r2]", new int[]{0xe19140f2});
        ARM.put("ldrd r4, r5, [r1, #8]", new int[]{0xe1c140d8});
        ARM.put("ldrd r4, r5, [r1], r2", new int[]{0xe08140d2});
        ARM.put("str r0, [r1]", new int[]{0xe5810000});
        ARM.put("strb r0, [r1, #1]", new int[]{0xe5c10001});
        ARM.put("strh r0, [r1, #-2]!", new int[]{0xe16100b2});
        ARM.put("str r0, [r1, r2, lsl #2]", new int[]{0xe7810102});
        ARM.put("strd r2, r3, [r1, #8]!", new int[]{0xe1e120f8});
        ARM.put("str pc, [r1]", new int[]{0xe581f000});
        ARM.put("ldm r1!, {r4, r5, r6}", new int[]{0xe8b10070});
        ARM.put("ldmib r1, {r4, r5}", new int[]{0xe9910030});
        ARM.put("ldmda r1, {r4, r5}", new int[]{0xe8110030});
        ARM.put("ldmdb r1!, {r4, r5}", new int[]{0xe9310030});
        ARM.put("ldm r1, {r1, r4}", new int[]{0xe8910012});
        ARM.put("stm r1!, {r0, r2, r3}", new int[]{0xe8a1000d});
        ARM.put("stmdb r1!, {r0, lr}; ldm r1!, {r4, pc}", new int[]{0xe9214001, 0xe8b18010});
        ARM.put("str lr, [r1]; ldr pc, [r1]", new int[]{0xe581e000, 0xe591f000});
        ARM.put("mov ip, sp; mov sp, r1; push {r0, r3}; pop {r4, r5}; mov sp, ip", new int[]{0xe1a0c00d, 0xe1a0d001, 0xe92d0009, 0xe8bd0030, 0xe1a0d00c});
        ARM.put("ldrex r4, [r1]; strex r5, r0, [r1]", new int[]{0xe1914f9f, 0xe1815f90});
        ARM.put("ldrexd r4, r5, [r1]; strexd r6, r2, r3, [r1]", new int[]{0xe1b14f9f, 0xe1a16f92});
        ARM.put("vldr d0, [r1]; vstr d0, [r1, #8]", new int[]{0xed910b00, 0xed810b02});
        ARM.put("vldr s1, [r1, #4]; vstr s1, [r1]", new int[]{0xedd10a01, 0xedc10a00});
        ARM.put("vldm r1!, {d0-d2}; vstmdb r1!, {d1-d2}", new int[]{0xecb10b06, 0xed211b04});
        ARM.put("vld1.8 {d0, d1}, [r1]; vst1.32 {d0[1]}, [r1]!", new int[]{0xf4210a0f, 0xf481088d});
        ARM.put("vld4.16 {d0-d3}, [r1]!; vst2.8 {d0, d1}, [r1]", new int[]{0xf421004d, 0xf401080f});
        ARM.put("cmp r2, #8; ldreq r4, [r1]; ldrne r5, [r1]; strne r0, [r1]", new int[]{0xe3520008, 0x05914000, 0x15915000, 0x15810000});
        ARM.put("add r1, r1, #1; ldr r4, [r1]; str r0, [r1, #7]", new int[]{0xe2811001, 0xe5914000, 0xe5810007});
        ARM.put("add r1, r1, #2; ldrd r4, r5, [r1]; strd r2, r3, [r1, #8]", new int[]{0xe2811002, 0xe1c140d0, 0xe1c120f8});
        ARM.put("add r1, r1, #2; ldm r1!, {r4, r5}; stm r1, {r0, r2}", new int[]{0xe2811002, 0xe8b10030, 0xe8810005});
    }
    static {
        THUMB.put("ldr r4, [r1, #4]", new int[]{0xbf00684c});
        THUMB.put("ldrb r4, [r1, #1]", new int[]{0xbf00784c});
        THUMB.put("ldrh r4, [r1, #2]", new int[]{0xbf00884c});
        THUMB.put("ldr r4, [r1, r2]", new int[]{0xbf00588c});
        THUMB.put("ldrsb r4, [r1, r2]", new int[]{0xbf00568c});
        THUMB.put("ldrsh r4, [r1, r2]", new int[]{0xbf005e8c});
        THUMB.put("str r0, [r1, #4]", new int[]{0xbf006048});
        THUMB.put("strb r0, [r1, r2]", new int[]{0xbf005488});
        THUMB.put("strh r0, [r1, #2]", new int[]{0xbf008048});
        THUMB.put("ldm r1!, {r4, r5}", new int[]{0xbf00c930});
        THUMB.put("ldm r1, {r1, r4}", new int[]{0xbf00c912});
        THUMB.put("stm r1!, {r0, r2, r3}", new int[]{0xbf00c10d});
        THUMB.put("ldr r4, [r1, #-4]", new int[]{0x4c04f851});
        THUMB.put("ldrsh.w r4, [r1, #2]", new int[]{0x4002f9b1});
        THUMB.put("ldrb.w r4, [r1], #1", new int[]{0x4b01f811});
        THUMB.put("ldr.w r4, [r1, r2, lsl #2]", new int[]{0x4022f851});
        THUMB.put("str.w r0, [r1, r2, lsl #1]", new int[]{0x0012f841});
        THUMB.put("strh r0, [r1, #-2]!", new int[]{0x0d02f821});
        THUMB.put("ldrd r4, r5, [r1, #8]", new int[]{0x4502e9d1});
        THUMB.put("strd r0, r3, [r1, #-8]!", new int[]{0x0302e961});
        THUMB.put("ldmdb r1!, {r4, r5}", new int[]{0x0030e931});
        THUMB.put("stmdb r1!, {r0, r3, lr}", new int[]{0x4009e921});
        THUMB.put("mov ip, sp; mov sp, r1; push {r0, r3, lr}; pop {r4, r5, r6}; mov sp, ip", new int[]{0x468d46ec, 0xbc70b509, 0xbf0046e5});
        THUMB.put("str.w lr, [r1]; ldr.w pc, [r1]", new int[]{0xe000f8c1, 0xf000f8d1});
        THUMB.put("movs r4, #1; strb r4, [r1, r2]; tbb [r1, r2]; movs r4, #2; movs r5, #3", new int[]{0x548c2401, 0xf002e8d1, 0x25032402});
        THUMB.put("cmp r2, #8; itee eq; ldreq r4, [r1]; ldrne r5, [r1]; strne r0, [r1]", new int[]{0xbf0e2a08, 0x680d680c, 0xbf006008});
        THUMB.put("ldrex r4, [r1]; strex r5, r0, [r1]", new int[]{0x4f00e851, 0x0500e841});
        THUMB.put("ldrexh r4, [r1]; strexh r5, r0, [r1]", new int[]{0x4f5fe8d1, 0x0f55e8c1});
        THUMB.put("vldr d0, [r1]; vstr d0, [r1, #8]", new int[]{0x0b00ed91, 0x0b02ed81});
        THUMB.put("vld1.8 {d0, d1}, [r1]!; vst1.8 {d0, d1}, [r1]", new int[]{0x0a0df921, 0x0a0ff901});
        THUMB.put("adds r1, #2; ldrd r4, r5, [r1]; stm r1!, {r0, r2}", new int[]{0xe9d13102, 0xc1054500});
    }
    static {
        A64.put("ldr x4, [x1]", new int[]{0xf9400024});
        A64.put("ldr w4, [x1, #4]", new int[]{0xb9400424});
        A64.put("ldrb w4, [x1, #1]", new int[]{0x39400424});
        A64.put("ldrh w4, [x1, #2]", new int[]{0x79400424});
        A64.put("ldrsw x4, [x1, #4]", new int[]{0xb9800424});
        A64.put("ldrsb w4, [x1, #7]", new int[]{0x39c01c24});
        A64.put("ldrsh x4, [x1, #2]", new int[]{0x79800424});
        A64.put("ldur x4, [x1, #-3]", new int[]{0xf85fd024});
        A64.put("ldr x4, [x1], #8", new int[]{0xf8408424});
        A64.put("ldr w4, [x1, #-4]!", new int[]{0xb85fcc24});
        A64.put("ldr x4, [x1, x2]", new int[]{0xf8626824});
        A64.put("ldr w4, [x1, w2, sxtw #2]", new int[]{0xb862d824});
        A64.put("ldp x4, x5, [x1]", new int[]{0xa9401424});
        A64.put("ldpsw x4, x5, [x1, #8]", new int[]{0x69411424});
        A64.put("ldp w4, w5, [x1], #8", new int[]{0x28c11424});
        A64.put("ldnp x4, x5, [x1, #16]", new int[]{0xa8411424});
        A64.put("ldr xzr, [x1]", new int[]{0xf940003f});
        A64.put("str x0, [x1]", new int[]{0xf9000020});
        A64.put("strb w0, [x1, #1]", new int[]{0x39000420});
        A64.put("strh w0, [x1, #2]!", new int[]{0x78002c20});
        A64.put("str xzr, [x1, #8]", new int[]{0xf900043f});
        A64.put("stp x0, x3, [x1, #-16]!", new int[]{0xa9bf0c20});
        A64.put("stp w0, wzr, [x1]", new int[]{0x29007c20});
        A64.put("str w0, [x1, x2, lsl #2]", new int[]{0xb8227820});
        A64.put("ldar x4, [x1]", new int[]{0xc8dffc24});
        A64.put("ldarb w4, [x1]", new int[]{0x08dffc24});
        A64.put("stlr w0, [x1]", new int[]{0x889ffc20});
        A64.put("stlrh w0, [x1]", new int[]{0x489ffc20});
        A64.put("ldxr x4, [x1]; stxr w5, x0, [x1]", new int[]{0xc85f7c24, 0xc8057c20});
        A64.put("ldaxp x4, x5, [x1]; stlxp w6, x2, x3, [x1]", new int[]{0xc87f9424, 0xc8268c22});
        A64.put("ldr q0, [x1]; str q0, [x1, #16]", new int[]{0x3dc00020, 0x3d800420});
        A64.put("ldp q0, q1, [x1], #32; stp q1, q0, [x1]", new int[]{0xacc10420, 0xad000021});
        A64.put("ldr d0, [x1]; str d0, [x1, #-8]!", new int[]{0xfd400020, 0xfc1f8c20});
        A64.put("ldr b0, [x1, #3]; str h0, [x1, #6]", new int[]{0x3d400c20, 0x7d000c20});
        A64.put("ldp s0, s1, [x1]; stp d0, d1, [x1, #8]", new int[]{0x2d400420, 0x6d008420});
        A64.put("ld1 {v0.16b, v1.16b}, [x1], #32; st1 {v1.s}[2], [x1]", new int[]{0x4cdfa020, 0x4d008021});
        A64.put("ld4 {v0.4h, v1.4h, v2.4h, v3.4h}, [x1]; st2 {v0.8b, v1.8b}, [x1]", new int[]{0x0c400420, 0x0c008020});
        A64.put("ld1r {v0.2d}, [x1]; st1 {v0.16b}, [x1], x2", new int[]{0x4d40cc20, 0x4c827020});
        A64.put("dc zva, x1", new int[]{0xd50b7421});
        A64.put("add x1, x1, #1; ldr x4, [x1]; stp x0, x3, [x1, #8]", new int[]{0x91000421, 0xf9400024, 0xa9008c20});
    }

    private static final int BX_LR = 0xe12fff1e;
    private static final int THUMB_BX_LR = 0xbf004770; // bx lr; nop
    private static final int RET = 0xd65f03c0;

    private static final int PAGE = 0x1000;
    private static final int DATA = PAGE + 0x800; // what the second register points at

    /** What a hook does: the ones that only look may be called later. */
    private enum Mode { ACTING, LOOKING, LOOKING_AT_CODE_TOO }

    private static class Recorder implements ReadHook, WriteHook, CodeHook {
        final UnidbgPointer block;
        final int pc;
        final List<String> seen = new ArrayList<>();
        Recorder(UnidbgPointer block, boolean is64Bit) {
            this.block = block;
            this.pc = is64Bit ? Arm64Const.UC_ARM64_REG_PC : ArmConst.UC_ARM_REG_PC;
        }
        private void add(String what, Backend backend, long address, int size, String value) {
            long at = (backend.reg_read(pc).longValue() & 0xffffffffL) - block.peer;
            seen.add(what + " pc=0x" + Long.toHexString(at) + " address=0x" + Long.toHexString(address - block.peer) + " size=" + size + value);
        }
        /** Of a read: the code hook has the same parameters, and is told apart by the user object. */
        @Override
        public void hook(Backend backend, long address, int size, Object user) {
            if (user == this) {
                add("run", backend, address, size, "");
                return;
            }
            byte[] bytes = backend.mem_read(address, size);
            long value = 0;
            for (int i = 0; i < size; i++) {
                value |= (bytes[i] & 0xffL) << (i * 8);
            }
            add("read", backend, address, size, " value=0x" + Long.toHexString(value));
        }
        @Override
        public void hook(Backend backend, long address, int size, long value, Object user) {
            long bits = size == 8 ? value : value & (1L << (size * 8)) - 1;
            add("write", backend, address, size, " value=0x" + Long.toHexString(bits));
        }
        @Override
        public void onAttach(UnHook unHook) {
        }
        @Override
        public void detach() {
        }
    }

    private static class LookingRecorder extends Recorder implements ReplayableReadHook, ReplayableWriteHook, ReplayableCodeHook {
        LookingRecorder(UnidbgPointer block, boolean is64Bit) {
            super(block, is64Bit);
        }
    }

    private static final int TAG_SHIFT = 56;

    /**
     * What the hooks see of each case, then its registers and its data after.
     *
     * @param tag the top byte of the address that the second register has, which 64-bit code has ignored
     */
    private static Map<String, List<String>> run(BackendFactory factory, boolean is64Bit, boolean thumb, Map<String, int[]> cases, Mode mode, long tag) throws IOException {
        Map<String, List<String>> results = new LinkedHashMap<>();
        AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
        try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
            Backend backend = emulator.getBackend();
            UnidbgPointer block = emulator.getMemory().mmap(PAGE * 2, UnicornConst.UC_PROT_ALL);
            UnidbgPointer data = UnidbgPointer.pointer(emulator, block.peer + DATA);
            Recorder recorder = mode == Mode.ACTING ? new Recorder(block, is64Bit) : new LookingRecorder(block, is64Bit);
            backend.hook_add_new((ReadHook) recorder, block.peer + PAGE, block.peer + PAGE * 2 - 1, null);
            backend.hook_add_new((WriteHook) recorder, block.peer + PAGE, block.peer + PAGE * 2 - 1, null);
            if (mode == Mode.LOOKING_AT_CODE_TOO) {
                backend.hook_add_new((CodeHook) recorder, block.peer, block.peer + PAGE - 1, recorder);
            }
            byte[] bytes = new byte[0x100];
            for (int i = 0; i < bytes.length; i++) {
                bytes[i] = (byte) (i * 7 + 0x83);
            }
            int code = 0;
            int first = is64Bit ? Arm64Const.UC_ARM64_REG_X0 : ArmConst.UC_ARM_REG_R0;
            for (Map.Entry<String, int[]> entry : cases.entrySet()) {
                int[] instructions = entry.getValue();
                UnidbgPointer function = UnidbgPointer.pointer(emulator, block.peer + code);
                function.write(0, instructions, 0, instructions.length);
                function.setInt(instructions.length * 4L, is64Bit ? RET : thumb ? THUMB_BX_LR : BX_LR);
                code += instructions.length * 4 + 4;
                UnidbgPointer.pointer(emulator, data.peer - bytes.length / 2).write(bytes);
                for (int i = 4; i <= 6; i++) {
                    backend.reg_write(first + i, i);
                }
                Object low = is64Bit ? (Object) 0x8877665544332211L : 0x44332211;
                Object high = is64Bit ? (Object) 0xffeeddccbbaa9988L : 0xbbaa9988;
                Object address = is64Bit ? (Object) (data.peer | tag << TAG_SHIFT) : data;
                Module.emulateFunction(emulator, function.peer + (thumb ? 1 : 0), low, address, 8, high);
                String name = backend.getClass().getSimpleName() + " " + mode + " tag=" + tag + ": " + entry.getKey();
                assertNull(name, emulator.getFailure());
                List<String> result = new ArrayList<>(recorder.seen);
                recorder.seen.clear();
                for (int i = 0; i <= 6; i++) {
                    long value = backend.reg_read(first + i).longValue();
                    if (i == 1 && is64Bit) {
                        assertEquals(name, tag, value >>> TAG_SHIFT);
                        value ^= tag << TAG_SHIFT;
                    }
                    result.add((is64Bit ? "x" : "r") + i + "=0x" + Long.toHexString(is64Bit ? value : value & 0xffffffffL));
                }
                result.add(new BigInteger(1, UnidbgPointer.pointer(emulator, data.peer - bytes.length / 2).getByteArray(0, bytes.length)).toString(16));
                results.put(entry.getKey(), result);
            }
        }
        return results;
    }

    private void check(boolean is64Bit, boolean thumb, Map<String, int[]> cases, Mode mode) throws IOException {
        check(is64Bit, thumb, cases, mode, 0);
    }

    private void check(boolean is64Bit, boolean thumb, Map<String, int[]> cases, Mode mode, long tag) throws IOException {
        Map<String, List<String>> expected = run(new Unicorn2Factory(false), is64Bit, thumb, cases, Mode.LOOKING_AT_CODE_TOO, 0);
        for (BackendFactory factory : TestBackends.of(is64Bit)) {
            Map<String, List<String>> results = run(factory, is64Bit, thumb, cases, mode, tag);
            for (Map.Entry<String, List<String>> entry : results.entrySet()) {
                List<String> steps = new ArrayList<>(expected.get(entry.getKey()));
                if (mode != Mode.LOOKING_AT_CODE_TOO) {
                    steps.removeIf(step -> step.startsWith("run"));
                }
                assertEquals(factory.getClass().getSimpleName() + " " + mode + ": " + entry.getKey(), String.join("\n", steps), String.join("\n", entry.getValue()));
            }
        }
    }

    @Test
    public void arm() throws IOException {
        check(false, false, ARM, Mode.ACTING);
    }

    @Test
    public void armLooking() throws IOException {
        check(false, false, ARM, Mode.LOOKING);
    }

    @Test
    public void armLookingAtCodeToo() throws IOException {
        check(false, false, ARM, Mode.LOOKING_AT_CODE_TOO);
    }

    @Test
    public void thumb() throws IOException {
        check(false, true, THUMB, Mode.ACTING);
    }

    @Test
    public void thumbLooking() throws IOException {
        check(false, true, THUMB, Mode.LOOKING);
    }

    @Test
    public void thumbLookingAtCodeToo() throws IOException {
        check(false, true, THUMB, Mode.LOOKING_AT_CODE_TOO);
    }

    @Test
    public void a64() throws IOException {
        check(true, false, A64, Mode.ACTING);
    }

    @Test
    public void a64Looking() throws IOException {
        check(true, false, A64, Mode.LOOKING);
    }

    @Test
    public void a64LookingAtCodeToo() throws IOException {
        check(true, false, A64, Mode.LOOKING_AT_CODE_TOO);
    }

    /** The hooks see the address that the memory has */
    @Test
    public void a64TaggedAddress() throws IOException {
        for (Mode mode : Mode.values()) {
            check(true, false, A64, mode, 0x5a);
        }
    }

}
