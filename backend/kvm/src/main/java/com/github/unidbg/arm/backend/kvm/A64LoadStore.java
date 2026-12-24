package com.github.unidbg.arm.backend.kvm;

/**
 * Decodes the A64 loads and stores whose memory accesses the read / write hooks report, from the encoding alone: which
 * registers move, how many bytes each, and how the address is formed, as memaccess.h of the hypervisor backend does.
 * Only the forms seen in traces are decoded; the others come back as {@link #UNKNOWN}, for the caller to throw with
 * the instruction word.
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

    static final int EXTEND_NONE = 0;
    static final int EXTEND_UXTW = 1;
    static final int EXTEND_SXTW = 2;

    final int insn;
    int kind = UNKNOWN;
    boolean write;
    /** The base register, 31 = SP */
    int rn;
    /** Added to the base for the access: 0 when post-indexed */
    long offset;
    /** The offset register, -1 for none; 31 = the zero register */
    int rm = -1;
    /** How the offset register widens to 64 bits */
    int extend = EXTEND_NONE;
    /** Then shifted left by this */
    int shift;
    /** The status register of a store exclusive, 31 = the zero register */
    int rs = -1;
    /** SIMD & FP registers rather than general purpose ones */
    boolean simd;
    /** Bytes each register moves, at consecutive addresses */
    int size;
    /** Registers moved */
    int count;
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
            boolean o0 = (insn & (1 << 15)) != 0;
            if (o1) {
                if (o2 || insn >= 0) { // CAS (o2 set), CASP (size 0x)
                    return;
                }
                // LDXP / LDAXP / STXP / STLXP: Rt at the address, Rt2 after it
                size = 4 << ((insn >>> 30) & 1);
                count = 2;
                regs[1] = (insn >>> 10) & 0x1f;
            } else {
                size = 1 << (insn >>> 30);
                count = 1;
            }
            write = !load;
            regs[0] = rt;
            if (o2) { // LDAR / STLR; LDLAR / STLLR without o0
                if (!o0) {
                    return;
                }
                kind = PLAIN;
            } else if (load) { // LDXR / LDAXR and the pairs
                kind = LOAD_EXCLUSIVE;
            } else { // STXR / STLXR and the pairs
                kind = STORE_EXCLUSIVE;
                rs = (insn >>> 16) & 0x1f;
            }
            return;
        }

        if ((insn & 0x3a000000) == 0x28000000) { // opc 101 V 0 idx L imm7 Rt2 Rn Rt: register pair
            int idx = (insn >>> 23) & 3;
            int opc = insn >>> 30;
            boolean load = (insn & (1 << 22)) != 0;
            simd = (insn & (1 << 26)) != 0;
            if (idx == 0) { // LDNP / STNP
                return;
            }
            if (simd) {
                if (opc == 3) {
                    return;
                }
                size = 4 << opc;
            } else {
                if (opc != 0 && opc != 2) { // LDPSW, STGP
                    return;
                }
                size = opc == 2 ? 8 : 4;
            }
            write = !load;
            if (idx != 1) {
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

        if ((insn & 0x3b200000) == 0x38000000) { // size 111 V 00 opc 0 imm9 op2 Rn Rt
            int op2 = (insn >>> 10) & 3;
            if (op2 == 2) { // LDTR / STTR
                return;
            }
            if (notSingleRegister()) {
                return;
            }
            if (op2 != 1) { // unscaled or pre-indexed; post-indexed accesses the base
                offset = signExtend((insn >>> 12) & 0x1ff, 9);
            }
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
                    break;
                case 6:
                    extend = EXTEND_SXTW;
                    break;
                default: // UXTB, UXTH, SXTB, SXTH, SXTX
                    return;
            }
            rm = (insn >>> 16) & 0x1f;
            if ((insn & (1 << 12)) != 0) {
                shift = log2Size(size);
            }
            kind = PLAIN;
            return;
        }

        // 0 Q 001100 0 L 000000 opcode size Rn Rt, and post-indexed 0 Q 001100 1 L 0 Rm opcode size Rn Rt: multiple
        // structures
        if ((insn & 0xbfbf0000) == 0x0c000000 || (insn & 0xbfa00000) == 0x0c800000) {
            int registers;
            switch ((insn >>> 12) & 0xf) {
                case 0x7:
                    registers = 1;
                    break;
                case 0xa:
                    registers = 2;
                    break;
                case 0x6:
                    registers = 3;
                    break;
                case 0x2:
                    registers = 4;
                    break;
                default: // LD2 / LD3 / LD4 and ST2 / ST3 / ST4 interleave
                    return;
            }
            simd = true;
            write = (insn & (1 << 22)) == 0;
            size = (insn & (1 << 30)) != 0 ? 16 : 8;
            count = registers;
            for (int i = 0; i < registers; i++) {
                regs[i] = (rt + i) & 0x1f;
            }
            kind = PLAIN;
        }
        // literal loads, atomic memory operations, single structures, LDAPR and the rest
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
        return address;
    }

    String describe(long pc) {
        return "pc=0x" + Long.toHexString(pc) + ", insn=0x" + String.format("%08x", insn);
    }
}
