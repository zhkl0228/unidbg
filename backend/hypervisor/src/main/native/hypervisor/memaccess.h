#pragma once

#include <cstdint>

/*
 * Decodes the A64 loads and stores whose memory accesses the read / write hooks report, from the encoding alone:
 * which registers move, how many bytes each, and how the address is formed. Only the forms checked against unicorn2
 * are decoded; the others come back as LDST_UNKNOWN, for the caller to report with the instruction word.
 */

enum ldst_kind {
  LDST_NONE,             // not a load or store
  LDST_UNKNOWN,          // a load or store of a form not decoded yet
  LDST_PLAIN,
  LDST_LOAD_EXCLUSIVE,
  LDST_STORE_EXCLUSIVE,
  LDST_ZERO_BLOCK,       // DC ZVA: zeroes the aligned block holding the address in regs[0]
  LDST_ATOMIC,           // LDADD, SWP and the rest: loads regs[0], and stores what combine_atomic makes of it and of rs
  LDST_COMPARE_SWAP,     // CAS and CASP: loads rs, a pair with a count of 2, and stores regs where it was equal to that
};

#define LDST_PC 32       // the base of a literal load, rn: the index of the pc in a record of the step ring too
#define ATOMIC_SWP 8     // the last operation of an LDST_ATOMIC

enum ldst_extend {
  EXTEND_NONE,
  EXTEND_UXTW,
  EXTEND_SXTW,
};

typedef struct ldst {
  int kind;
  bool write;
  int rn;             // the base register, 31 = SP, or LDST_PC
  int64_t offset;     // added to the base for the access: 0 when post-indexed
  int rm;             // the offset register, -1 for none; 31 = the zero register
  int extend;         // how the offset register widens to 64 bits
  int shift;          // then shifted left by this
  int rs;             // the status register of a store exclusive, the operand of an atomic memory operation, or what
                      // a compare and swap compares with; 31 = the zero register
  int operation;      // of an LDST_ATOMIC, o3:opc of its encoding
  bool simd;          // SIMD & FP registers rather than general purpose ones
  int size;           // bytes each register moves, or each of its elements, at consecutive addresses
  int count;          // registers moved
  int elements;       // of each register, from the one at the index lane on: the first of every register, then the
  int lane;           // second of every register; the other registers move whole, as one element
  int regs[4];        // the registers, 31 = the zero register for general purpose ones
} t_ldst;

static inline int64_t sign_extend(uint64_t value, int bits) {
  return (int64_t) (value << (64 - bits)) >> (64 - bits);
}

static inline int log2_size(int size) {
  return __builtin_ctz(size);
}

/*
 * The size of a single register load / store (size 111 V 0x opc ...) and its direction; false for the
 * prefetches and the unallocated encodings.
 */
static inline bool single_register(uint32_t insn, t_ldst *ldst) {
  int size = (int) (insn >> 30);
  int opc = (int) ((insn >> 22) & 3);
  ldst->simd = (insn & (1u << 26)) != 0;
  if(ldst->simd) {
    if(opc & 2) { // the 128-bit Q register
      if(size != 0) {
        return false;
      }
      ldst->size = 16;
    } else {
      ldst->size = 1 << size;
    }
    ldst->write = (opc & 1) == 0;
  } else {
    if(size == 3 && opc >= 2) { // PRFM
      return false;
    }
    if(size == 2 && opc == 3) {
      return false;
    }
    ldst->size = 1 << size; // LDRS* loads size bytes too, sign-extended
    ldst->write = opc == 0;
  }
  ldst->count = 1;
  ldst->regs[0] = (int) (insn & 0x1f);
  return true;
}

/*
 * The registers of the SIMD structures, consecutive from Rt on, and their direction.
 */
static inline void simd_structures(uint32_t insn, t_ldst *ldst, int count) {
  ldst->simd = true;
  ldst->write = (insn & (1u << 22)) == 0;
  ldst->count = count;
  for(int i = 0; i < count; i++) {
    ldst->regs[i] = (int) ((insn & 0x1f) + i) & 0x1f;
  }
  ldst->kind = LDST_PLAIN;
}

/*
 * What an LDST_ATOMIC stores, in the low size bytes, for the value there and the operand, those of rs.
 */
static inline uint64_t combine_atomic(const t_ldst *ldst, uint64_t value, uint64_t operand) {
  // Sign-extended, which keeps the unsigned order too
  int64_t a = sign_extend(value, ldst->size * 8);
  int64_t b = sign_extend(operand, ldst->size * 8);
  switch(ldst->operation) {
    case 0: // LDADD
      return (uint64_t) a + (uint64_t) b;
    case 1: // LDCLR
      return a & ~b;
    case 2: // LDEOR
      return a ^ b;
    case 3: // LDSET
      return a | b;
    case 4: // LDSMAX
      return a > b ? a : b;
    case 5: // LDSMIN
      return a < b ? a : b;
    case 6: // LDUMAX
      return (uint64_t) a > (uint64_t) b ? a : b;
    case 7: // LDUMIN
      return (uint64_t) a < (uint64_t) b ? a : b;
    default: // SWP
      return b;
  }
}

static inline void decode_ldst(uint32_t insn, t_ldst *ldst) {
  ldst->kind = LDST_UNKNOWN;
  ldst->write = false;
  ldst->rn = (int) ((insn >> 5) & 0x1f);
  ldst->offset = 0;
  ldst->rm = -1;
  ldst->extend = EXTEND_NONE;
  ldst->shift = 0;
  ldst->rs = -1;
  ldst->operation = 0;
  ldst->simd = false;
  ldst->size = 0;
  ldst->count = 0;
  ldst->elements = 1;
  ldst->lane = 0;
  int rt = (int) (insn & 0x1f);

  if((insn & 0x0a000000) != 0x08000000) { // op0 x1x0: loads and stores
    if((insn & 0xffffffe0) == 0xd50b7420) { // DC ZVA, outside that group
      ldst->kind = LDST_ZERO_BLOCK;
      ldst->write = true;
      ldst->count = 1;
      ldst->regs[0] = rt;
    } else {
      ldst->kind = LDST_NONE;
    }
    return;
  }

  if((insn & 0x3f000000) == 0x08000000) { // size 001000 o2 L o1 Rs o0 Rt2 Rn Rt
    bool o2 = (insn & (1u << 23)) != 0;
    bool load = (insn & (1u << 22)) != 0;
    bool o1 = (insn & (1u << 21)) != 0;
    ldst->regs[0] = rt;
    ldst->rs = (int) ((insn >> 16) & 0x1f);
    if(o1 && !o2) { // a pair: Rt at the address, Rt2 after it
      ldst->size = 4 << ((insn >> 30) & 1);
      ldst->count = 2;
      ldst->regs[1] = (int) ((insn >> 10) & 0x1f);
    } else {
      ldst->size = 1 << (insn >> 30);
      ldst->count = 1;
    }
    if(o1 && (o2 || (int32_t) insn >= 0)) { // CAS (o2 set), CASP (size 0x), of Rt and the register after it
      if(((insn >> 10) & 0x1f) == 0x1f) {
        ldst->regs[1] = rt + 1;
        ldst->kind = LDST_COMPARE_SWAP;
      }
      return;
    }
    ldst->write = !load;
    if(o2) { // LDAR / STLR, LDLAR / STLLR
      ldst->kind = LDST_PLAIN;
    } else if(load) { // LDXR / LDAXR and the pairs
      ldst->kind = LDST_LOAD_EXCLUSIVE;
    } else { // STXR / STLXR and the pairs
      ldst->kind = LDST_STORE_EXCLUSIVE;
    }
    return;
  }

  if((insn & 0x3a000000) == 0x28000000) { // opc 101 V 0 idx L imm7 Rt2 Rn Rt: register pair
    int idx = (int) ((insn >> 23) & 3);
    int opc = (int) (insn >> 30);
    bool load = (insn & (1u << 22)) != 0;
    ldst->simd = (insn & (1u << 26)) != 0;
    if(ldst->simd) {
      if(opc == 3) {
        return;
      }
      ldst->size = 4 << opc;
    } else {
      if(opc == 3 || (opc == 1 && !load)) { // STGP
        return;
      }
      ldst->size = opc == 2 ? 8 : 4; // LDPSW loads 4 bytes too, sign-extended
    }
    ldst->write = !load;
    if(idx != 1) { // no-allocate, signed offset or pre-indexed; post-indexed accesses the base
      ldst->offset = sign_extend((insn >> 15) & 0x7f, 7) * ldst->size;
    }
    ldst->count = 2;
    ldst->regs[0] = rt;
    ldst->regs[1] = (int) ((insn >> 10) & 0x1f);
    ldst->kind = LDST_PLAIN;
    return;
  }

  if((insn & 0x3b000000) == 0x39000000) { // size 111 V 01 opc imm12 Rn Rt: unsigned offset
    if(!single_register(insn, ldst)) {
      return;
    }
    ldst->offset = (int64_t) ((insn >> 10) & 0xfff) << log2_size(ldst->size);
    ldst->kind = LDST_PLAIN;
    return;
  }

  // size 111 V 00 opc 0 imm9 op2 Rn Rt, and LDAPUR / STLUR: size 011 0 01 opc 0 imm9 00 Rn Rt
  if((insn & 0x3b200000) == 0x38000000 || (insn & 0x3f200c00) == 0x19000000) {
    if(!single_register(insn, ldst)) {
      return;
    }
    if(((insn >> 10) & 3) != 1) { // unscaled, unprivileged or pre-indexed; post-indexed accesses the base
      ldst->offset = sign_extend((insn >> 12) & 0x1ff, 9);
    }
    ldst->kind = LDST_PLAIN;
    return;
  }

  // 11 111 0 00 M S 1 imm9 W 1 Rn Rt: LDRAA / LDRAB, pre-indexed with W. The guest has no pointer authentication on,
  // which leaves the address as it is
  if((insn & 0xff200400) == 0xf8200400) {
    ldst->size = 8;
    ldst->offset = sign_extend((insn & (1u << 22)) >> 13 | ((insn >> 12) & 0x1ff), 10) * 8;
    ldst->count = 1;
    ldst->regs[0] = rt;
    ldst->kind = LDST_PLAIN;
    return;
  }

  if((insn & 0x3b200c00) == 0x38200800) { // size 111 V 00 opc 1 Rm option S 10 Rn Rt: register offset
    if(!single_register(insn, ldst)) {
      return;
    }
    switch((insn >> 13) & 7) {
      case 2:
        ldst->extend = EXTEND_UXTW;
        break;
      case 3: // LSL
      case 7: // SXTX
        break;
      case 6:
        ldst->extend = EXTEND_SXTW;
        break;
      default: // unallocated
        return;
    }
    ldst->rm = (int) ((insn >> 16) & 0x1f);
    if(insn & (1u << 12)) {
      ldst->shift = log2_size(ldst->size);
    }
    ldst->kind = LDST_PLAIN;
    return;
  }

  if((insn & 0x3b000000) == 0x18000000) { // opc 011 V 00 imm19 Rt: literal
    int opc = (int) (insn >> 30);
    if(opc == 3) { // PRFM
      return;
    }
    ldst->simd = (insn & (1u << 26)) != 0;
    ldst->size = ldst->simd ? 4 << opc : opc == 1 ? 8 : 4; // LDRSW loads 4 bytes too, sign-extended
    ldst->rn = LDST_PC;
    ldst->offset = sign_extend((insn >> 5) & 0x7ffff, 19) * 4;
    ldst->count = 1;
    ldst->regs[0] = rt;
    ldst->kind = LDST_PLAIN;
    return;
  }

  if((insn & 0x3f200c00) == 0x38200000) { // size 111 0 00 A R 1 Rs o3 opc 00 Rn Rt: atomic memory operations
    ldst->operation = (int) ((insn >> 12) & 0xf);
    ldst->size = 1 << (insn >> 30);
    ldst->count = 1;
    ldst->regs[0] = rt;
    if(ldst->operation <= ATOMIC_SWP) {
      ldst->rs = (int) ((insn >> 16) & 0x1f);
      ldst->kind = LDST_ATOMIC;
    } else if(ldst->operation == 0xc) { // LDAPR
      ldst->kind = LDST_PLAIN;
    }
    return;
  }

  // 0 Q 001100 0 L 000000 opcode size Rn Rt, and post-indexed 0 Q 001100 1 L 0 Rm opcode size Rn Rt:
  // multiple structures
  if((insn & 0xbfbf0000) == 0x0c000000 || (insn & 0xbfa00000) == 0x0c800000) {
    int opcode = (int) ((insn >> 12) & 0xf);
    int count;
    switch(opcode) {
      case 0x7: // LD1 / ST1
        count = 1;
        break;
      case 0x8: // LD2 / ST2
      case 0xa: // LD1 / ST1
        count = 2;
        break;
      case 0x4: // LD3 / ST3
      case 0x6: // LD1 / ST1
        count = 3;
        break;
      case 0x0: // LD4 / ST4
      case 0x2: // LD1 / ST1
        count = 4;
        break;
      default: // unallocated
        return;
    }
    ldst->size = (insn & (1u << 30)) ? 16 : 8;
    if((opcode & 3) == 0) { // LD2 / LD3 / LD4 and ST2 / ST3 / ST4 interleave
      int bytes = ldst->size;
      ldst->size = 1 << ((insn >> 10) & 3);
      ldst->elements = bytes / ldst->size;
    }
    simd_structures(insn, ldst, count);
    return;
  }

  // 0 Q 001101 0 L R 00000 opcode S size Rn Rt, and post-indexed 0 Q 001101 1 L R Rm opcode S size Rn Rt:
  // single structure
  if((insn & 0xbf9f0000) == 0x0d000000 || (insn & 0xbf800000) == 0x0d800000) {
    int opcode = (int) ((insn >> 13) & 7);
    int size = (int) ((insn >> 10) & 3);
    int scale = opcode >> 1;
    if(scale == 3) { // LD1R / LD2R / LD3R / LD4R: an element for all of the register
      ldst->size = 1 << size;
    } else {
      if(scale == 2 && (size & 1)) {
        scale = 3;
      }
      ldst->size = 1 << scale;
      ldst->lane = (int) ((insn >> 30) << 3 | ((insn >> 10) & 7)) >> scale; // Q:S:size
    }
    simd_structures(insn, ldst, (int) ((opcode & 1) << 1 | ((insn >> 21) & 1)) + 1);
  }
  // the memory tags, the memory copies and the rest
}
