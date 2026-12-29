package com.github.unidbg.arm.backend.kvm;

/**
 * Decodes the A64 loads and stores whose memory accesses the read / write hooks report, from the encoding alone: which
 * registers move, how many bytes each, and how the address is formed. Only the forms checked against unicorn2 are
 * decoded; the others come back as {@link #UNKNOWN}, for the caller to throw with the instruction word.
 */
final class A64LoadStore {

    /** Not a load or store */
    static final int NONE = 0;
    /** A load or store of a form not decoded yet */
    static final int UNKNOWN = 1;
    static final int PLAIN = 2;
    static final int LOAD_EXCLUSIVE = 3;
    static final int STORE_EXCLUSIVE = 4;
    /** DC ZVA: zeroes the aligned block holding the address in regs[0] */
    static final int ZERO_BLOCK = 5;
    /** LDADD, SWP and the rest: loads regs[0], and stores what {@link #combine(long, long)} makes of it and of rs */
    static final int ATOMIC = 6;
    /** CAS and CASP: loads rs, a pair of them with a count of 2, and stores regs where it was equal to what was loaded */
    static final int COMPARE_SWAP = 7;

    /** The base of a literal load, rn: the index of the pc in a record of the step ring too */
    static final int PC = 32;

    private static final int SWP = 8; // the last operation of an ATOMIC

    static final int EXTEND_NONE = 0;
    static final int EXTEND_UXTW = 1;
    static final int EXTEND_SXTW = 2;

    final int insn;
    int kind = UNKNOWN;
    boolean write;
    /** The base register, 31 = SP, or {@link #PC} */
    int rn;
    /** Added to the base for the access: 0 when post-indexed */
    long offset;
    /** The offset register, -1 for none; 31 = the zero register */
    int rm = -1;
    /** How the offset register widens to 64 bits */
    int extend = EXTEND_NONE;
    /** Then shifted left by this */
    int shift;
    /**
     * The status register of a store exclusive, the operand of an atomic memory operation, or what a compare and swap
     * compares with; 31 = the zero register
     */
    int rs = -1;
    /** The operation of an {@link #ATOMIC}, o3:opc of its encoding */
    private int operation;
    /** SIMD & FP registers rather than general purpose ones */
    boolean simd;
    /** Bytes each register moves, or each of its elements, at consecutive addresses */
    int size;
    /** Registers moved */
    int count;
    /**
     * The elements each register moves, from the one at the index lane on: the first of every register, then the second
     * of every register. The other registers move whole, as one element.
     */
    int elements = 1;
    int lane;
    /** The registers, 31 = the zero register for general purpose ones */
    final int[] regs = new int[4];

    private A64LoadStore(int insn) {
        this.insn = insn;
        this.rn = (insn >>> 5) & 0x1f;
    }

    private static long signExtend(long value, int bits) {
        return value << (64 - bits) >> (64 - bits);
    }

    private static int log2Size(int size) {
        return Integer.numberOfTrailingZeros(size);
    }

    /**
     * Decodes the size of a single register load / store (size 111 V 0x opc ...) and its direction; true for the
     * prefetches and the unallocated encodings, which are none.
     */
    private boolean notSingleRegister() {
        int sizeField = insn >>> 30;
        int opc = (insn >>> 22) & 3;
        simd = (insn & (1 << 26)) != 0;
        if (simd) {
            if ((opc & 2) != 0) { // the 128-bit Q register
                if (sizeField != 0) {
                    return true;
                }
                size = 16;
            } else {
                size = 1 << sizeField;
            }
            write = (opc & 1) == 0;
        } else {
            if (sizeField == 3 && opc >= 2) { // PRFM
                return true;
            }
            if (sizeField == 2 && opc == 3) {
                return true;
            }
            size = 1 << sizeField; // LDRS* loads size bytes too, sign-extended
            write = opc == 0;
        }
        count = 1;
        regs[0] = insn & 0x1f;
        return false;
    }

    /**
     * Whether ARMv8.0 has no such instruction, which leaves it to the CPU: LDADD to SWP, CAS, CASP, LDAPR, LDAPUR and STLUR.
     */
    boolean isOptional() {
        return kind == ATOMIC || kind == COMPARE_SWAP ||
                kind == PLAIN && ((insn & 0x3ffffc00) == 0x38bfc000 || (insn & 0x3f200c00) == 0x19000000);
    }

    /**
     * LDRAA and LDRAB
     */
    boolean isAuthenticated() {
        return (insn & 0xff200400) == 0xf8200400;
    }

    static A64LoadStore decode(int insn) {
        A64LoadStore ldst = new A64LoadStore(insn);
        ldst.decode();
        return ldst;
    }

    private void decode() {
        int rt = insn & 0x1f;

        if ((insn & 0x0a000000) != 0x08000000) { // op0 x1x0: loads and stores
            if ((insn & 0xffffffe0) == 0xd50b7420) { // DC ZVA, outside that group
                kind = ZERO_BLOCK;
                write = true;
                count = 1;
                regs[0] = rt;
            } else {
                kind = NONE;
            }
            return;
        }

        if ((insn & 0x3f000000) == 0x08000000) { // size 001000 o2 L o1 Rs o0 Rt2 Rn Rt
            boolean o2 = (insn & (1 << 23)) != 0;
            boolean load = (insn & (1 << 22)) != 0;
            boolean o1 = (insn & (1 << 21)) != 0;
            boolean pair = o1 && !o2;
            regs[0] = rt;
            rs = (insn >>> 16) & 0x1f;
            if (pair) { // Rt at the address, Rt2 after it
                size = 4 << ((insn >>> 30) & 1);
                count = 2;
                regs[1] = (insn >>> 10) & 0x1f;
            } else {
                size = 1 << (insn >>> 30);
                count = 1;
            }
            if (o1 && (o2 || insn >= 0)) { // CAS (o2 set), CASP (size 0x), of Rt and the register after it
                if (((insn >>> 10) & 0x1f) == 0x1f) {
                    regs[1] = rt + 1;
                    kind = COMPARE_SWAP;
                }
                return;
            }
            write = !load;
            if (o2) { // LDAR / STLR, LDLAR / STLLR
                kind = PLAIN;
            } else if (load) { // LDXR / LDAXR and the pairs
                kind = LOAD_EXCLUSIVE;
            } else { // STXR / STLXR and the pairs
                kind = STORE_EXCLUSIVE;
            }
            return;
        }

        if ((insn & 0x3a000000) == 0x28000000) { // opc 101 V 0 idx L imm7 Rt2 Rn Rt: register pair
            int idx = (insn >>> 23) & 3;
            int opc = insn >>> 30;
            boolean load = (insn & (1 << 22)) != 0;
            simd = (insn & (1 << 26)) != 0;
            if (simd) {
                if (opc == 3) {
                    return;
                }
                size = 4 << opc;
            } else {
                if (opc == 3 || opc == 1 && !load) { // STGP
                    return;
                }
                size = opc == 2 ? 8 : 4; // LDPSW loads 4 bytes too, sign-extended
            }
            write = !load;
            if (idx != 1) { // no-allocate, signed offset or pre-indexed; post-indexed accesses the base
                offset = signExtend((insn >>> 15) & 0x7f, 7) * size;
            }
            count = 2;
            regs[0] = rt;
            regs[1] = (insn >>> 10) & 0x1f;
            kind = PLAIN;
            return;
        }

        if ((insn & 0x3b000000) == 0x39000000) { // size 111 V 01 opc imm12 Rn Rt: unsigned offset
            if (notSingleRegister()) {
                return;
            }
            offset = (long) ((insn >>> 10) & 0xfff) << log2Size(size);
            kind = PLAIN;
            return;
        }

        // size 111 V 00 opc 0 imm9 op2 Rn Rt, and LDAPUR / STLUR: size 011 0 01 opc 0 imm9 00 Rn Rt
        if ((insn & 0x3b200000) == 0x38000000 || (insn & 0x3f200c00) == 0x19000000) {
            if (notSingleRegister()) {
                return;
            }
            if (((insn >>> 10) & 3) != 1) { // unscaled, unprivileged or pre-indexed; post-indexed accesses the base
                offset = signExtend((insn >>> 12) & 0x1ff, 9);
            }
            kind = PLAIN;
            return;
        }

        // 11 111 0 00 M S 1 imm9 W 1 Rn Rt: LDRAA / LDRAB, pre-indexed with W. The guest has no pointer authentication on,
        // which leaves the address as it is
        if ((insn & 0xff200400) == 0xf8200400) {
            size = 8;
            offset = signExtend((insn & (1 << 22)) >>> 13 | (insn >>> 12) & 0x1ff, 10) * 8;
            count = 1;
            regs[0] = rt;
            kind = PLAIN;
            return;
        }

        if ((insn & 0x3b200c00) == 0x38200800) { // size 111 V 00 opc 1 Rm option S 10 Rn Rt: register offset
            if (notSingleRegister()) {
                return;
            }
            switch ((insn >>> 13) & 7) {
                case 2:
                    extend = EXTEND_UXTW;
                    break;
                case 3: // LSL
                case 7: // SXTX
                    break;
                case 6:
                    extend = EXTEND_SXTW;
                    break;
                default: // unallocated
                    return;
            }
            rm = (insn >>> 16) & 0x1f;
            if ((insn & (1 << 12)) != 0) {
                shift = log2Size(size);
            }
            kind = PLAIN;
            return;
        }

        if ((insn & 0x3b000000) == 0x18000000) { // opc 011 V 00 imm19 Rt: literal
            int opc = insn >>> 30;
            if (opc == 3) { // PRFM
                return;
            }
            simd = (insn & (1 << 26)) != 0;
            size = simd ? 4 << opc : opc == 1 ? 8 : 4; // LDRSW loads 4 bytes too, sign-extended
            rn = PC;
            offset = signExtend((insn >>> 5) & 0x7ffff, 19) * 4;
            count = 1;
            regs[0] = rt;
            kind = PLAIN;
            return;
        }

        if ((insn & 0x3f200c00) == 0x38200000) { // size 111 0 00 A R 1 Rs o3 opc 00 Rn Rt: atomic memory operations
            operation = (insn >>> 12) & 0xf;
            size = 1 << (insn >>> 30);
            count = 1;
            regs[0] = rt;
            if (operation <= SWP) {
                rs = (insn >>> 16) & 0x1f;
                kind = ATOMIC;
            } else if (operation == 0xc) { // LDAPR
                kind = PLAIN;
            }
            return;
        }

        // 0 Q 001100 0 L 000000 opcode size Rn Rt, and post-indexed 0 Q 001100 1 L 0 Rm opcode size Rn Rt: multiple
        // structures
        if ((insn & 0xbfbf0000) == 0x0c000000 || (insn & 0xbfa00000) == 0x0c800000) {
            int opcode = (insn >>> 12) & 0xf;
            int registers;
            switch (opcode) {
                case 0x7: // LD1 / ST1
                    registers = 1;
                    break;
                case 0x8: // LD2 / ST2
                case 0xa: // LD1 / ST1
                    registers = 2;
                    break;
                case 0x4: // LD3 / ST3
                case 0x6: // LD1 / ST1
                    registers = 3;
                    break;
                case 0x0: // LD4 / ST4
                case 0x2: // LD1 / ST1
                    registers = 4;
                    break;
                default: // unallocated
                    return;
            }
            size = (insn & (1 << 30)) != 0 ? 16 : 8;
            if ((opcode & 3) == 0) { // LD2 / LD3 / LD4 and ST2 / ST3 / ST4 interleave
                int bytes = size;
                size = 1 << ((insn >>> 10) & 3);
                elements = bytes / size;
            }
            structures(registers);
            return;
        }

        // 0 Q 001101 0 L R 00000 opcode S size Rn Rt, and post-indexed 0 Q 001101 1 L R Rm opcode S size Rn Rt: single
        // structure
        if ((insn & 0xbf9f0000) == 0x0d000000 || (insn & 0xbf800000) == 0x0d800000) {
            int opcode = (insn >>> 13) & 7;
            int sizeField = (insn >>> 10) & 3;
            int scale = opcode >>> 1;
            if (scale == 3) { // LD1R / LD2R / LD3R / LD4R: an element for all of the register
                size = 1 << sizeField;
            } else {
                if (scale == 2 && (sizeField & 1) != 0) {
                    scale = 3;
                }
                size = 1 << scale;
                lane = ((insn >>> 30) << 3 | (insn >>> 10) & 7) >>> scale; // Q:S:size
            }
            structures(((opcode & 1) << 1 | (insn >>> 21) & 1) + 1);
        }
        // the memory tags, the memory copies and the rest
    }

    /**
     * The registers of the SIMD structures, consecutive from Rt on, and their direction.
     */
    private void structures(int registers) {
        simd = true;
        write = (insn & (1 << 22)) == 0;
        count = registers;
        for (int i = 0; i < registers; i++) {
            regs[i] = ((insn & 0x1f) + i) & 0x1f;
        }
        kind = PLAIN;
    }

    /**
     * What an {@link #ATOMIC} stores, in the low size bytes, for the value there and the operand, those of rs.
     */
    long combine(long value, long operand) {
        // Sign-extended, which keeps the unsigned order too
        long a = signExtend(value, size * 8);
        long b = signExtend(operand, size * 8);
        switch (operation) {
            case 0: // LDADD
                return a + b;
            case 1: // LDCLR
                return a & ~b;
            case 2: // LDEOR
                return a ^ b;
            case 3: // LDSET
                return a | b;
            case 4: // LDSMAX
                return Math.max(a, b);
            case 5: // LDSMIN
                return Math.min(a, b);
            case 6: // LDUMAX
                return Long.compareUnsigned(a, b) > 0 ? a : b;
            case 7: // LDUMIN
                return Long.compareUnsigned(a, b) < 0 ? a : b;
            default: // SWP
                return b;
        }
    }

    /**
     * The address an access goes to: TCR_EL1.TBI0 has the top byte ignored, where bit 55 selects TTBR0_EL1.
     */
    static long untagged(long address) {
        return (address & (1L << 55)) != 0 ? address : address & ((1L << 56) - 1);
    }

    /**
     * The address of the access from the registers it reads: the base, and the offset register, 0 for the zero register
     * and for none.
     */
    long address(long base, long index) {
        long address = base + offset;
        if (rm >= 0) {
            long value = index;
            if (extend == EXTEND_UXTW) {
                value = value & 0xffffffffL;
            } else if (extend == EXTEND_SXTW) {
                value = (int) value;
            }
            address += value << shift;
        }
        return untagged(address);
    }

    String describe(long pc) {
        return "pc=0x" + Long.toHexString(pc) + ", insn=0x" + String.format("%08x", insn);
    }
}
