package com.github.unidbg.arm.backend.kvm;

/**
 * Decodes the A32 and Thumb loads and stores whose memory accesses the read / write hooks report, from the encoding
 * alone, as unicorn2 makes them: each access in its order, its offset from the address of the first, its size and the
 * register, or the bytes of a SIMD & FP register, it moves. Only the forms seen in traces and checked against unicorn2
 * are decoded; the others come back as {@link #UNKNOWN}, for the caller to throw with the instruction.
 */
final class A32LoadStore {

    /** A load or store of a form not decoded yet */
    static final int UNKNOWN = 1;
    static final int PLAIN = 2;
    /** LDREX, LDAEX and their B, H and D: one access of all their bytes */
    static final int LOAD_EXCLUSIVE = 3;
    static final int STORE_EXCLUSIVE = 4;

    private static final long MASK = 0xffffffffL;

    /**
     * The registers an access reads for its address and the values of a store.
     */
    interface Registers {
        /**
         * R0 to R14, 32 bits.
         */
        long core(int n);

        /**
         * The 8 bytes of Dn, little-endian.
         */
        byte[] d(int n);

        /**
         * The C flag, which RRX shifts in.
         */
        boolean carry();
    }

    /**
     * VLD1-VLD4 and VST1-VST4 of multiple structures by their type field: the register groups, the structures of a
     * group interleaved, and the spacing of their registers, as the Arm ARM has them.
     */
    private static final int[] STRUCTURE_GROUPS = {1, 1, 4, 2, 1, 1, 3, 1, 1, 1, 2};
    private static final int[] STRUCTURE_INTERLEAVE = {4, 4, 1, 2, 3, 3, 1, 1, 2, 2, 1};
    private static final int[] STRUCTURE_SPACING = {1, 2, 1, 2, 1, 2, 1, 1, 1, 2, 1};

    final int insn;
    final boolean thumb;
    int kind = UNKNOWN;
    boolean write;
    /** The base register, 15 for the pc */
    private int rn;
    /** The pc as the base is word aligned, as for the literal loads; TBB and TBH take it as it is */
    private boolean alignPc;
    /** Whether the offset is added to the base for the first access: false when post-indexed, LDM and STM from the base */
    private boolean index = true;
    private boolean add = true;
    private long imm;
    /** The offset register, -1 for none, shifted by its shift type and amount as DecodeImmShift() has them, RRX as ROR 0 */
    private int rm = -1;
    private int shiftType;
    private int shiftAmount;

    /** The accesses */
    int count;
    final int[] offsets = new int[32];
    final int[] sizes = new int[32];
    /** The register of each: a general one, or the D register its bytes are in */
    private final int[] regs = new int[32];
    /** Where the bytes of each are in its D register, -1 for a general register */
    private final int[] lanes = new int[32];

    private A32LoadStore(int insn, boolean thumb) {
        this.insn = insn;
        this.thumb = thumb;
    }

    private void access(int offset, int size, int reg, int lane) {
        offsets[count] = offset;
        sizes[count] = size;
        regs[count] = reg;
        lanes[count] = lane;
        count++;
        kind = PLAIN;
    }

    /**
     * Accesses of consecutive general registers of the list, 4 bytes each, from the lowest: LDM, STM, PUSH and POP.
     */
    private void list(int registers) {
        for (int n = 0, i = 0; n < 16; n++) {
            if ((registers & (1 << n)) != 0) {
                access(4 * i++, 4, n, -1);
            }
        }
    }

    /**
     * The address of the first access, from the registers before the instruction at pc runs.
     */
    long address(Registers registers, long pc) {
        long base;
        if (rn == 15) {
            base = thumb ? (alignPc ? (pc + 4) & ~3L : pc + 4) : pc + 8;
        } else {
            base = registers.core(rn);
        }
        if (!index) {
            return base & MASK;
        }
        long offset = rm >= 0 ? shift(registers, registers.core(rm)) : imm;
        return (add ? base + offset : base - offset) & MASK;
    }

    private long shift(Registers registers, long value) {
        switch (shiftType) {
            case 0:
                return (value << shiftAmount) & MASK;
            case 1:
                return value >>> shiftAmount;
            case 2:
                return (long) ((int) value >> Math.min(shiftAmount, 31)) & MASK;
            case 3:
                if (shiftAmount == 0) { // RRX
                    return (registers.carry() ? 1L << 31 : 0) | value >>> 1;
                }
                return (value >>> shiftAmount | value << (32 - shiftAmount)) & MASK;
            default:
                throw new IllegalStateException("shiftType=" + shiftType);
        }
    }

    /**
     * The value of the store's access i: its register, the pc the address of the instruction plus 8 in A32, or its bytes
     * of a D register.
     */
    long value(Registers registers, long pc, int i) {
        int size = sizes[i];
        if (lanes[i] < 0) {
            long value = regs[i] == 15 ? pc + 8 : registers.core(regs[i]);
            return size == 4 ? value & MASK : value & ((1L << (size * 8)) - 1);
        }
        byte[] d = registers.d(regs[i]);
        long value = 0;
        for (int b = 0; b < size; b++) {
            value |= (d[lanes[i] + b] & 0xffL) << (b * 8);
        }
        return value;
    }

    /**
     * The general register the access i of a load writes, -1 for one that writes none: TBB and TBH.
     */
    int loaded(int i) {
        return regs[i];
    }

    String describe(long pc) {
        return (thumb ? "thumb" : "arm") + " insn=0x" + Integer.toHexString(insn) + ", pc=0x" + Long.toHexString(pc);
    }

    static A32LoadStore decodeArm(int insn) {
        A32LoadStore ldst = new A32LoadStore(insn, false);
        if ((insn & 0xff100000) == 0xf4000000) {
            ldst.structure(insn);
        } else if ((insn >>> 28) != 0xf) { // the unconditional ones, PLD and the like, make no access a hook sees
            ldst.arm(insn);
        }
        return ldst;
    }

    private void arm(int insn) {
        rn = (insn >>> 16) & 0xf;
        int rt = (insn >>> 12) & 0xf;
        boolean load = (insn & (1 << 20)) != 0;
        index = (insn & (1 << 24)) != 0;
        add = (insn & (1 << 23)) != 0;
        write = !load;
        if ((insn & 0x0c000000) == 0x04000000 && (insn & 0x02000010) != 0x02000010) { // LDR, STR, LDRB, STRB and their T
            if ((insn & (1 << 25)) == 0) {
                imm = insn & 0xfff;
            } else {
                rm = insn & 0xf;
                shiftType = (insn >>> 5) & 3;
                int amount = (insn >>> 7) & 0x1f;
                shiftAmount = (shiftType == 1 || shiftType == 2) && amount == 0 ? 32 : amount;
            }
            access(0, (insn & (1 << 22)) != 0 ? 1 : 4, rt, -1);
        } else if ((insn & 0x0f8002f0) == 0x01800290) { // LDREX, STREX, LDAEX, STLEX and their B, H and D
            kind = load ? LOAD_EXCLUSIVE : STORE_EXCLUSIVE;
        } else if ((insn & 0x0f800ff0) == 0x01800c90 && ((insn >>> 21) & 3) != 1) { // LDA, STL and their B and H
            int sz = (insn >>> 21) & 3;
            access(0, sz == 0 ? 4 : sz == 2 ? 1 : 2, load ? rt : insn & 0xf, -1);
        } else if ((insn & 0x0e000090) == 0x00000090 && (insn & 0x60) != 0) { // the halfword, signed byte and dual ones
            if ((insn & (1 << 22)) != 0) {
                imm = (insn >>> 4) & 0xf0 | insn & 0xf;
            } else {
                rm = insn & 0xf;
            }
            int op2 = (insn >>> 5) & 3;
            if (op2 == 1) { // LDRH, STRH
                access(0, 2, rt, -1);
            } else if (load) { // LDRSB, LDRSH
                access(0, op2 == 2 ? 1 : 2, rt, -1);
            } else { // LDRD, STRD
                write = op2 == 3;
                access(0, 4, rt, -1);
                access(4, 4, rt + 1, -1);
            }
        } else if ((insn & 0x0e400000) == 0x08000000) { // LDM, STM, PUSH and POP, without the user registers
            int registers = insn & 0xffff;
            multiple(index, add, Integer.bitCount(registers));
            list(registers);
        } else if ((insn & 0x0e000e00) == 0x0c000a00) {
            floatingPoint(insn);
        }
    }

    /**
     * The address of an LDM or STM of count registers: IA from the base, IB after it, DA and DB below it.
     */
    private void multiple(boolean before, boolean increment, int count) {
        if (increment) {
            index = before;
            imm = 4;
        } else {
            index = true;
            add = false;
            imm = before ? 4L * count : 4L * count - 4;
        }
    }

    /**
     * VLDR, VSTR, VLDM, VSTM, VPUSH and VPOP, of A32 or of T32, which has the same encoding.
     */
    private void floatingPoint(int insn) {
        rn = (insn >>> 16) & 0xf;
        write = (insn & (1 << 20)) == 0;
        boolean p = (insn & (1 << 24)) != 0;
        boolean u = (insn & (1 << 23)) != 0;
        boolean w = (insn & (1 << 21)) != 0;
        boolean doubles = (insn & (1 << 8)) != 0;
        int vd = (insn >>> 12) & 0xf;
        int d = (insn >>> 22) & 1;
        int first = doubles ? d << 4 | vd : vd << 1 | d; // Dn, or Sn
        int imm8 = insn & 0xff;
        if (p && !w) { // VLDR, VSTR
            alignPc = true;
            index = true;
            add = u;
            imm = imm8 << 2;
            single(0, doubles, first);
        } else if (p != u) { // VLDM and VSTM, IA from the base or DB below it, which writes back as VLDR does not
            index = p;
            add = u;
            imm = imm8 << 2;
            int registers = doubles ? imm8 / 2 : imm8;
            for (int i = 0; i < registers; i++) {
                single(i * (doubles ? 8 : 4), doubles, first + i);
            }
        }
    }

    /**
     * An access of Dn, or of Sn, which is the low or the high half of D(n / 2).
     */
    private void single(int offset, boolean doubles, int n) {
        if (doubles) {
            access(offset, 8, n, 0);
        } else {
            access(offset, 4, n >> 1, (n & 1) * 4);
        }
    }

    /**
     * VLD1-VLD4 and VST1-VST4 in their A32 encoding: of multiple structures, unicorn2 moving the elements of a structure
     * interleaved and those of VLD1 and VST1 a D register at a time; of one lane; and VLD1-VLD4 to all lanes.
     */
    private void structure(int insn) {
        rn = (insn >>> 16) & 0xf;
        index = false;
        write = (insn & (1 << 21)) == 0;
        int vd = (insn >>> 18) & 0x10 | (insn >>> 12) & 0xf;
        int registers = ((insn >>> 8) & 3) + 1;
        if ((insn & (1 << 23)) == 0) { // multiple structures
            int type = (insn >>> 8) & 0xf;
            if (type >= STRUCTURE_GROUPS.length) {
                return;
            }
            int interleave = STRUCTURE_INTERLEAVE[type];
            int esize = interleave == 1 ? 8 : 1 << ((insn >>> 6) & 3);
            int offset = 0;
            for (int group = 0; group < STRUCTURE_GROUPS[type]; group++) {
                for (int element = 0; element < 8 / esize; element++) {
                    for (int s = 0; s < interleave; s++) {
                        access(offset, esize, vd + group + STRUCTURE_SPACING[type] * s, element * esize);
                        offset += esize;
                    }
                }
            }
        } else if (((insn >>> 10) & 3) != 3) { // one lane
            int size = (insn >>> 10) & 3;
            int indexAlign = (insn >>> 4) & 0xf;
            int lane = indexAlign >>> (size + 1);
            int stride = size > 0 && (indexAlign & (1 << size)) != 0 ? 2 : 1;
            int esize = 1 << size;
            for (int r = 0; r < registers; r++) {
                access(r * esize, esize, vd + r * stride, lane * esize);
            }
        } else if (!write && (((insn >>> 6) & 3) != 3 || registers == 4)) { // to all lanes, the value in every lane: no lane of its own
            int size = (insn >>> 6) & 3;
            int esize = size == 3 ? 4 : 1 << size; // VLD4.32 with 16-byte alignment has size 3
            for (int r = 0; r < registers; r++) {
                access(r * esize, esize, -1, 0);
            }
        }
    }

    static A32LoadStore decodeThumb16(int hw) {
        A32LoadStore ldst = new A32LoadStore(hw, true);
        ldst.thumb16(hw);
        return ldst;
    }

    private void thumb16(int hw) {
        int rt = hw & 7;
        rn = (hw >>> 3) & 7;
        boolean load = (hw & (1 << 11)) != 0;
        write = !load;
        if ((hw & 0xf000) == 0x5000) { // register offset
            int op = (hw >>> 9) & 7;
            rm = (hw >>> 6) & 7;
            write = op < 3;
            access(0, new int[]{4, 2, 1, 1, 4, 2, 1, 2}[op], rt, -1);
        } else if ((hw & 0xe000) == 0x6000) { // LDR, STR, LDRB and STRB, immediate
            int size = (hw & (1 << 12)) != 0 ? 1 : 4;
            imm = ((hw >>> 6) & 0x1f) * size;
            access(0, size, rt, -1);
        } else if ((hw & 0xf000) == 0x8000) { // LDRH, STRH, immediate
            imm = ((hw >>> 6) & 0x1f) * 2;
            access(0, 2, rt, -1);
        } else if ((hw & 0xf000) == 0x9000) { // LDR, STR, SP relative
            rn = 13;
            imm = (hw & 0xff) << 2;
            access(0, 4, (hw >>> 8) & 7, -1);
        } else if ((hw & 0xf800) == 0x4800) { // LDR literal
            rn = 15;
            alignPc = true;
            imm = (hw & 0xff) << 2;
            write = false;
            access(0, 4, (hw >>> 8) & 7, -1);
        } else if ((hw & 0xfe00) == 0xb400) { // PUSH, LR with M
            int registers = hw & 0xff | (hw & 0x100) << 6;
            rn = 13;
            write = true;
            multiple(true, false, Integer.bitCount(registers));
            list(registers);
        } else if ((hw & 0xfe00) == 0xbc00) { // POP, the pc with P
            rn = 13;
            index = false;
            write = false;
            list(hw & 0xff | (hw & 0x100) << 7);
        } else if ((hw & 0xf000) == 0xc000) { // LDM, STM
            rn = (hw >>> 8) & 7;
            index = false;
            list(hw & 0xff);
        }
    }

    static A32LoadStore decodeThumb32(int insn) {
        A32LoadStore ldst = new A32LoadStore(insn, true);
        if ((insn & 0xff100000) == 0xf9000000) { // VLD1-VLD4 and VST1-VST4, the A32 encoding under another prefix
            ldst.structure(insn & 0x00ffffff | 0xf4000000);
        } else if ((insn & 0xee000e00) == 0xec000a00) {
            ldst.floatingPoint(insn);
        } else {
            ldst.thumb32(insn >>> 16, insn & 0xffff);
        }
        return ldst;
    }

    private void thumb32(int hw1, int hw2) {
        rn = hw1 & 0xf;
        int rt = hw2 >>> 12;
        boolean load = (hw1 & 0x10) != 0;
        write = !load;
        if ((hw1 & 0xfe00) == 0xf800) { // the single loads and stores
            int size = 1 << ((hw1 >>> 5) & 3);
            if (rn == 15) { // literal
                alignPc = true;
                add = (hw1 & 0x80) != 0;
                imm = hw2 & 0xfff;
            } else if ((hw1 & 0x80) != 0) {
                imm = hw2 & 0xfff;
            } else if ((hw2 & 0x800) != 0) { // 8 bits, P U W, LDRT and the like with P and U
                index = (hw2 & 0x400) != 0;
                add = (hw2 & 0x200) != 0;
                imm = hw2 & 0xff;
            } else if ((hw2 & 0xfc0) == 0) { // register, LSL 0-3
                rm = hw2 & 0xf;
                shiftAmount = (hw2 >>> 4) & 3;
            } else {
                return;
            }
            access(0, size, rt, -1);
        } else if ((insn & 0xfff0ffe0) == 0xe8d0f000) { // TBB, TBH
            rm = hw2 & 0xf;
            boolean halfword = (hw2 & 0x10) != 0;
            shiftAmount = halfword ? 1 : 0;
            write = false;
            access(0, halfword ? 2 : 1, -1, -1);
        } else if ((hw1 & 0xffe0) == 0xe840 || (hw1 & 0xffe0) == 0xe8c0 && (hw2 & 0x40) != 0) {
            kind = load ? LOAD_EXCLUSIVE : STORE_EXCLUSIVE;
        } else if ((hw1 & 0xffe0) == 0xe8c0 && (hw2 & 0xfc0) == 0xf80 && (hw2 & 0x30) != 0x30) { // LDA, STL and their B and H
            int op = (hw2 >>> 4) & 3;
            access(0, op == 2 ? 4 : op == 0 ? 1 : 2, rt, -1);
        } else if ((hw1 & 0xfe40) == 0xe840 && (hw1 & 0x0120) != 0) { // LDRD, STRD, immediate and literal
            index = (hw1 & 0x100) != 0;
            add = (hw1 & 0x80) != 0;
            alignPc = true;
            imm = (hw2 & 0xff) << 2;
            access(0, 4, rt, -1);
            access(4, 4, (hw2 >>> 8) & 0xf, -1);
        } else if ((hw1 & 0xffc0) == 0xe880 || (hw1 & 0xffc0) == 0xe900) { // LDM, STM, IA or DB, PUSH.W and POP.W
            boolean increment = (hw1 & 0xffc0) == 0xe880;
            multiple(!increment, increment, Integer.bitCount(hw2));
            list(hw2);
        }
    }
}
