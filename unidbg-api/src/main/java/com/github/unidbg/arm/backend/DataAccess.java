package com.github.unidbg.arm.backend;

import com.github.unidbg.arm.ARM;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.ArmConst;

/**
 * What an abort of a data access reports to an {@link EventMemHook}, as unicorn reports an access to unmapped memory: the
 * size of the element at the address of the abort and, for a store, its value. unicorn splits an access into elements, a
 * register of a pair or of a list, or an 8-byte half of a 128-bit one, and reports the first that faults.
 * <p>
 * For the backends that run the instruction on the CPU. The syndrome tells the size and the register for a load or store
 * of one general register when its ISV is set, which it never is for an abort KVM's guest takes at its EL1, nor for an
 * instruction of several registers. Otherwise the instruction at the pc tells: decoded are the families of instructions
 * whose accesses to unmapped memory were sampled on unicorn. Any other is reported with size 0, and a warning with the
 * instruction to decode it from.
 */
public final class DataAccess {

    private static final Logger log = LoggerFactory.getLogger(DataAccess.class);

    private static final long ISV = 1L << 24;
    private static final int OFFSET_SHIFT = 8; // a register of elements: its number, then the offset of the element in it

    public final int size;
    public final long value;

    private DataAccess(int size, long value) {
        this.size = size;
        this.value = value;
    }

    /**
     * The elements of an access: their size, whether they are stored, and from SIMD and floating-point registers or from
     * general ones, then the address of the first, of an access of several, and the register of each.
     */
    private static final class Elements {
        final int size;
        final boolean store;
        final boolean vector;
        final long address;
        final int[] registers;
        Elements(int size, boolean store, boolean vector, long address, int... registers) {
            this.size = size;
            this.store = store;
            this.vector = vector;
            this.address = address;
            this.registers = registers;
        }
    }

    /**
     * The access of the instruction at pc that aborted at far with the syndrome esr.
     */
    public static DataAccess of(Backend backend, boolean is64, long esr, long far, long pc) {
        boolean write = ((esr >> 6) & 1) != 0; // ISS.WnR
        if ((esr & ISV) != 0) {
            int size = 1 << ((esr >> 22) & 3); // ISS.SAS
            return new DataAccess(size, write ? general(backend, is64, (int) ((esr >> 16) & 0x1f)) & mask(size) : 0); // ISS.SRT
        }
        int insn;
        Elements elements;
        String set;
        if (is64) {
            insn = readInt(backend, pc);
            elements = decodeA64(backend, insn);
            set = "A64";
        } else if (ARM.isThumb(backend)) {
            insn = readShort(backend, pc);
            if (insn >>> 11 >= 0x1d) { // a 32-bit instruction
                insn = insn << 16 | readShort(backend, pc + 2);
                elements = decodeThumb32(backend, insn);
            } else {
                elements = decodeThumb16(backend, insn);
            }
            set = "T32";
        } else {
            insn = readInt(backend, pc);
            elements = decodeA32(backend, insn);
            set = "A32";
        }
        if (elements == null) {
            log.warn("Data access not decoded yet, reported with size 0: {} insn=0x{}, address=0x{}, write={}, pc=0x{}",
                    set, Integer.toHexString(insn), Long.toHexString(far), write, Long.toHexString(pc));
            return new DataAccess(0, 0);
        }
        int index = 0;
        if (elements.registers.length > 1) {
            long offset = (far - elements.address) << 8 >> 8; // the registers have the top byte the access ignores
            if (offset < 0 || offset >= (long) elements.size * elements.registers.length) {
                throw new IllegalStateException("Abort outside the access: " + set + " insn=0x" + Integer.toHexString(insn) + ", address=0x" + Long.toHexString(far) +
                        ", access=0x" + Long.toHexString(elements.address) + ", elements=" + elements.registers.length + "x" + elements.size + ", pc=0x" + Long.toHexString(pc));
            }
            index = (int) (offset / elements.size);
        }
        long value = 0;
        if (write && elements.store) {
            int register = elements.registers[index];
            if (elements.vector) {
                value = vector(backend, is64, register & ((1 << OFFSET_SHIFT) - 1), register >>> OFFSET_SHIFT);
            } else {
                value = general(backend, is64, register);
            }
            value &= mask(elements.size);
        }
        return new DataAccess(elements.size, value);
    }

    private static int readInt(Backend backend, long address) {
        byte[] bytes = backend.mem_read(address, 4);
        return (bytes[0] & 0xff) | (bytes[1] & 0xff) << 8 | (bytes[2] & 0xff) << 16 | (bytes[3] & 0xff) << 24;
    }

    private static int readShort(Backend backend, long address) {
        byte[] bytes = backend.mem_read(address, 2);
        return (bytes[0] & 0xff) | (bytes[1] & 0xff) << 8;
    }

    private static long mask(int size) {
        return size >= 8 ? -1L : (1L << (size * 8)) - 1;
    }

    /**
     * A general register as a load or store names it: 31 is the zero register of A64.
     */
    private static long general(Backend backend, boolean is64, int n) {
        if (is64) {
            switch (n) {
                case 29:
                    return backend.reg_read(Arm64Const.UC_ARM64_REG_X29).longValue();
                case 30:
                    return backend.reg_read(Arm64Const.UC_ARM64_REG_X30).longValue();
                case 31:
                    return 0;
                default:
                    return backend.reg_read(Arm64Const.UC_ARM64_REG_X0 + n).longValue();
            }
        }
        switch (n) {
            case 13:
                return backend.reg_read(ArmConst.UC_ARM_REG_SP).intValue() & 0xffffffffL;
            case 14:
                return backend.reg_read(ArmConst.UC_ARM_REG_LR).intValue() & 0xffffffffL;
            default:
                return backend.reg_read(ArmConst.UC_ARM_REG_R0 + n).intValue() & 0xffffffffL;
        }
    }

    /**
     * The 8 bytes at offset of a SIMD and floating-point register: Vn of A64, Dn of A32.
     */
    private static long vector(Backend backend, boolean is64, int n, int offset) {
        byte[] bytes = backend.reg_read_vector(is64 ? Arm64Const.UC_ARM64_REG_Q0 + n : ArmConst.UC_ARM_REG_D0 + n);
        long value = 0;
        for (int i = 7; i >= 0; i--) {
            value = value << 8 | (bytes[offset + i] & 0xff);
        }
        return value;
    }

    /**
     * Xn or SP, the base register of an A64 load or store.
     */
    private static long base64(Backend backend, int n) {
        return n == 31 ? backend.reg_read(Arm64Const.UC_ARM64_REG_SP).longValue() : general(backend, true, n);
    }

    private static int[] list(int registers) {
        int[] list = new int[Integer.bitCount(registers)];
        for (int i = 0, n = 0; n < 16; n++) {
            if ((registers & (1 << n)) != 0) {
                list[i++] = n;
            }
        }
        return list;
    }

    /**
     * V0 to V31 of A64, D0 to D31 of A32: a list that goes on after the last one has the first one next.
     */
    private static final int VECTORS = 32;

    /**
     * Consecutive SIMD and floating-point registers from first, each in elements of 8 bytes: the halves of a 128-bit one
     * when wide.
     */
    private static int[] vectors(int first, int count, boolean wide) {
        int[] registers = new int[wide ? count * 2 : count];
        for (int i = 0; i < count; i++) {
            int n = (first + i) % VECTORS;
            if (wide) {
                registers[2 * i] = n;
                registers[2 * i + 1] = n | 8 << OFFSET_SHIFT;
            } else {
                registers[i] = n;
            }
        }
        return registers;
    }

    private static Elements decodeA64(Backend backend, int insn) {
        int rt = insn & 0x1f;
        int rn = (insn >> 5) & 0x1f;
        int size = insn >>> 30;
        boolean vector = (insn & 0x04000000) != 0;
        boolean load = (insn & 0x00400000) != 0; // L of pairs, exclusives and structures, opc<0> of single registers
        if ((insn & 0x3b000000) == 0x39000000 || (insn & 0x3b200000) == 0x38000000 || (insn & 0x3b200c00) == 0x38200800) {
            // LDR and STR of a register: unsigned offset; unscaled, post-indexed, unprivileged or pre-indexed; register offset
            int opc = (insn >> 22) & 3;
            boolean wide = vector && opc >= 2; // a Q register, which unicorn accesses in halves
            int scale = wide ? 4 : size;
            long address = base64(backend, rn);
            if ((insn & 0x01000000) != 0) {
                address += (long) ((insn >> 10) & 0xfff) << scale;
            } else if ((insn & 0x00200000) == 0) {
                if (((insn >> 10) & 3) != 1) { // not post-indexed
                    int imm9 = (insn << 11) >> 23; // signed
                    address += imm9;
                }
            } else {
                long offset = general(backend, true, (insn >> 16) & 0x1f);
                int option = (insn >> 13) & 7;
                if ((option & 1) == 0) { // UXTW or SXTW
                    offset = (option & 4) != 0 ? (int) offset : offset & 0xffffffffL;
                }
                address += (insn & 0x1000) != 0 ? offset << scale : offset;
            }
            if (wide) {
                return new Elements(8, (opc & 1) == 0, true, address, vectors(rt, 1, true));
            }
            return new Elements(1 << size, vector ? (opc & 1) == 0 : opc == 0, vector, address, rt);
        }
        if ((insn & 0x3f200c00) == 0x38200000) { // LDADD, SWP and the other atomic operations: reads, as unicorn reports them
            return new Elements(1 << size, false, false, base64(backend, rn), rt);
        }
        if ((insn & 0x3a000000) == 0x28000000) { // LDP and STP: no-allocate, post-indexed, signed offset or pre-indexed
            int scale = vector ? 2 + size : 2 + (size >> 1);
            long address = base64(backend, rn);
            if (((insn >> 23) & 3) != 1) { // not post-indexed
                int imm7 = (insn << 10) >> 25; // signed
                address += (long) imm7 << scale;
            }
            int rt2 = (insn >> 10) & 0x1f;
            if (vector && size == 2) {
                return new Elements(8, !load, true, address, rt, rt | 8 << OFFSET_SHIFT, rt2, rt2 | 8 << OFFSET_SHIFT);
            }
            return new Elements(1 << scale, !load, vector, address, rt, rt2);
        }
        if ((insn & 0x3f000000) == 0x08000000) { // the exclusives, the acquires and releases, CAS
            boolean o2 = (insn & 0x00800000) != 0;
            boolean o1 = (insn & 0x00200000) != 0;
            if (o2) { // LDAR and STLR; CAS, a read as unicorn reports it
                return new Elements(1 << size, !load && !o1, false, 0, rt);
            }
            if (!o1) { // LDXR and STXR
                return new Elements(1 << size, !load, false, 0, rt);
            }
            return null; // LDXP, STXP and CASP
        }
        if ((insn & 0xffffffe0) == 0xd50b7420) { // DC ZVA, which unicorn reports as a write of zero to the first byte
            return new Elements(1, true, false, 0, 31);
        }
        if ((insn & 0xbfbf0000) == 0x0c000000 || (insn & 0xbfa00000) == 0x0c800000) { // LD1 and ST1 of several structures
            int count;
            switch ((insn >> 12) & 0xf) {
                case 0x7:
                    count = 1;
                    break;
                case 0xa:
                    count = 2;
                    break;
                case 0x6:
                    count = 3;
                    break;
                case 0x2:
                    count = 4;
                    break;
                default: // LD2, LD3, LD4 and their stores
                    return null;
            }
            return new Elements(8, !load, true, base64(backend, rn), vectors(rt, count, (insn & 0x40000000) != 0));
        }
        return null;
    }

    /**
     * VLDR and VSTR, of A32 and of T32 alike.
     */
    private static Elements vfpSingle(int insn) {
        int d = (insn >> 22) & 1;
        int vd = (insn >> 12) & 0xf;
        boolean store = (insn & 0x00100000) == 0;
        if ((insn & 0x100) != 0) {
            return new Elements(8, store, true, 0, d << 4 | vd);
        }
        int s = vd << 1 | d; // the low or high half of D(s/2)
        return new Elements(4, store, true, 0, s >> 1 | (s & 1) * 4 << OFFSET_SHIFT);
    }

    private static Elements decodeA32(Backend backend, int insn) {
        int rn = (insn >> 16) & 0xf;
        int rt = (insn >> 12) & 0xf;
        boolean load = (insn & 0x00100000) != 0;
        boolean p = (insn & 0x01000000) != 0;
        boolean u = (insn & 0x00800000) != 0;
        if ((insn & 0xff900000) == 0xf4000000) { // VLD1 and VST1 of several elements, of cond 1111 before the LDR space
            int count;
            switch ((insn >> 8) & 0xf) {
                case 0x7:
                    count = 1;
                    break;
                case 0xa:
                    count = 2;
                    break;
                case 0x6:
                    count = 3;
                    break;
                case 0x2:
                    count = 4;
                    break;
                default: // VLD2, VLD3, VLD4 and their stores
                    return null;
            }
            int d = (insn >> 18) & 0x10 | (insn >> 12) & 0xf;
            return new Elements(8, (insn & 0x00200000) == 0, true, general(backend, false, rn), vectors(d, count, false));
        }
        if ((insn & 0x0c000000) == 0x04000000) { // LDR, STR, LDRB and STRB
            return new Elements((insn & 0x00400000) != 0 ? 1 : 4, !load, false, 0, rt);
        }
        if ((insn & 0x0f800ff0) == 0x01800f90) { // LDREX and STREX, of words, doublewords, bytes and halfwords
            switch ((insn >> 21) & 3) {
                case 0:
                    return new Elements(4, !load, false, 0, load ? rt : insn & 0xf);
                case 1: // LDREXD, one access of 8 bytes as unicorn reports it
                    return load ? new Elements(8, false, false, 0, rt) : null;
                case 2:
                    return new Elements(1, !load, false, 0, load ? rt : insn & 0xf);
                default:
                    return new Elements(2, !load, false, 0, load ? rt : insn & 0xf);
            }
        }
        if ((insn & 0x0e000090) == 0x00000090 && (insn & 0x60) != 0) { // LDRH, STRH, LDRSB, LDRSH, LDRD and STRD
            switch ((insn >> 5) & 3 | (load ? 4 : 0)) {
                case 1:
                case 5:
                    return new Elements(2, !load, false, 0, rt);
                case 6:
                    return new Elements(1, false, false, 0, rt);
                case 7:
                    return new Elements(2, false, false, 0, rt);
                default: { // LDRD and STRD
                    if (rn == 15) { // LDRD of a literal
                        return null;
                    }
                    long offset = (insn & 0x00400000) != 0 ? (insn >> 4) & 0xf0 | insn & 0xf : general(backend, false, insn & 0xf);
                    long address = general(backend, false, rn) + (p ? (u ? offset : -offset) : 0);
                    return new Elements(4, (insn & 0x20) != 0, false, address & 0xffffffffL, rt, rt + 1);
                }
            }
        }
        if ((insn & 0x0e000000) == 0x08000000) { // LDM and STM
            int[] registers = list(insn & 0xffff);
            long address = general(backend, false, rn);
            if (u) {
                address += p ? 4 : 0;
            } else {
                address -= 4L * registers.length - (p ? 0 : 4);
            }
            return new Elements(4, !load, false, address & 0xffffffffL, registers);
        }
        if ((insn & 0x0f200e00) == 0x0d000a00) { // VLDR and VSTR
            return vfpSingle(insn);
        }
        return null;
    }

    private static Elements decodeThumb16(Backend backend, int insn) {
        int rt = insn & 7;
        boolean store = (insn & 0x800) == 0;
        switch (insn >> 12) {
            case 0x5: { // STR, STRH, STRB, LDRSB, LDR, LDRH, LDRB and LDRSH of a register offset
                int op = (insn >> 9) & 7;
                return new Elements(new int[]{4, 2, 1, 1, 4, 2, 1, 2}[op], op < 3, false, 0, rt);
            }
            case 0x6: // LDR and STR
                return new Elements(4, store, false, 0, rt);
            case 0x7: // LDRB and STRB
                return new Elements(1, store, false, 0, rt);
            case 0x8: // LDRH and STRH
                return new Elements(2, store, false, 0, rt);
            case 0x9: // LDR and STR, SP relative
                return new Elements(4, store, false, 0, (insn >> 8) & 7);
            case 0xb: { // PUSH and POP
                boolean push = (insn & 0x0e00) == 0x0400;
                int[] registers = list(insn & 0xff | ((insn & 0x100) != 0 ? (push ? 0x4000 : 0x8000) : 0));
                long sp = general(backend, false, 13);
                return new Elements(4, push, false, (push ? sp - 4L * registers.length : sp) & 0xffffffffL, registers);
            }
            case 0xc: // LDM and STM
                return new Elements(4, store, false, general(backend, false, (insn >> 8) & 7), list(insn & 0xff));
            default:
                return null;
        }
    }

    private static Elements decodeThumb32(Backend backend, int insn) {
        int hw1 = insn >>> 16;
        int hw2 = insn & 0xffff;
        int rn = hw1 & 0xf;
        int rt = hw2 >>> 12;
        boolean load = (hw1 & 0x10) != 0;
        if ((hw1 & 0xfe00) == 0xf800) { // LDR, STR, and their bytes and halfwords
            return new Elements(1 << ((hw1 >> 5) & 3), !load, false, 0, rt);
        }
        if ((hw1 & 0xfe40) == 0xe840 && (hw1 & 0x0120) != 0) { // LDRD and STRD
            if (rn == 15) { // LDRD of a literal
                return null;
            }
            long offset = (hw2 & 0xff) << 2;
            long address = general(backend, false, rn) + ((hw1 & 0x100) != 0 ? ((hw1 & 0x80) != 0 ? offset : -offset) : 0);
            return new Elements(4, !load, false, address & 0xffffffffL, rt, (hw2 >> 8) & 0xf);
        }
        if ((hw1 & 0xffe0) == 0xe840) { // LDREX and STREX
            return new Elements(4, !load, false, 0, rt);
        }
        if ((hw1 & 0xffe0) == 0xe8c0 && (hw2 & 0xc0) == 0x40) { // LDREXB, LDREXH, LDREXD and their stores
            switch ((hw2 >> 4) & 3) {
                case 0:
                    return new Elements(1, !load, false, 0, rt);
                case 1:
                    return new Elements(2, !load, false, 0, rt);
                case 3: // LDREXD, one access of 8 bytes as unicorn reports it
                    return load ? new Elements(8, false, false, 0, rt) : null;
                default:
                    return null;
            }
        }
        if ((hw1 & 0xffc0) == 0xe880 || (hw1 & 0xffc0) == 0xe900) { // LDM and STM, increment after or decrement before
            int[] registers = list(hw2);
            long address = general(backend, false, rn);
            if ((hw1 & 0x0100) != 0) {
                address -= 4L * registers.length;
            }
            return new Elements(4, !load, false, address & 0xffffffffL, registers);
        }
        if ((insn & 0xff200e00) == 0xed000a00) { // VLDR and VSTR
            return vfpSingle(insn);
        }
        return null;
    }

}
