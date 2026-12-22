#pragma once

#include <cstdint>

/*
 * Decodes the A64 loads and stores whose memory accesses the read / write hooks report, from the encoding alone:
 * which registers move, how many bytes each, and how the address is formed. Only the forms seen in traces are
 * decoded; the others come back as LDST_UNKNOWN, for the caller to report with the instruction word.
 */

enum ldst_kind {
  LDST_NONE,             // not a load or store
  LDST_UNKNOWN,          // a load or store of a form not decoded yet
  LDST_PLAIN,
  LDST_LOAD_EXCLUSIVE,
  LDST_STORE_EXCLUSIVE,
  LDST_ZERO_BLOCK,       // DC ZVA: zeroes the aligned block holding the address in regs[0]
};

enum ldst_extend {
  EXTEND_NONE,
  EXTEND_UXTW,
  EXTEND_SXTW,
};

typedef struct ldst {
  int kind;
  bool write;
  int rn;             // the base register, 31 = SP
  int64_t offset;     // added to the base for the access: 0 when post-indexed
  int rm;             // the offset register, -1 for none; 31 = the zero register
  int extend;         // how the offset register widens to 64 bits
  int shift;          // then shifted left by this
  int rs;             // the status register of a store exclusive, 31 = the zero register
  bool simd;          // SIMD & FP registers rather than general purpose ones
  int size;           // bytes each register moves, at consecutive addresses
  int count;          // registers moved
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

static inline void decode_ldst(uint32_t insn, t_ldst *ldst) {
  ldst->kind = LDST_UNKNOWN;
  ldst->write = false;
  ldst->rn = (int) ((insn >> 5) & 0x1f);
  ldst->offset = 0;
  ldst->rm = -1;
  ldst->extend = EXTEND_NONE;
  ldst->shift = 0;
  ldst->rs = -1;
  ldst->simd = false;
  ldst->size = 0;
  ldst->count = 0;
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
    bool o0 = (insn & (1u << 15)) != 0;
    if(o1) {
      if(o2 || (int32_t) insn >= 0) { // CAS (o2 set), CASP (size 0x)
        return;
      }
      // LDXP / LDAXP / STXP / STLXP: Rt at the address, Rt2 after it
      ldst->size = 4 << ((insn >> 30) & 1);
      ldst->count = 2;
      ldst->regs[1] = (int) ((insn >> 10) & 0x1f);
    } else {
      ldst->size = 1 << (insn >> 30);
      ldst->count = 1;
    }
    ldst->write = !load;
    ldst->regs[0] = rt;
    if(o2) { // LDAR / STLR; LDLAR / STLLR without o0
      if(!o0) {
        return;
      }
      ldst->kind = LDST_PLAIN;
    } else if(load) { // LDXR / LDAXR and the pairs
      ldst->kind = LDST_LOAD_EXCLUSIVE;
    } else { // STXR / STLXR and the pairs
      ldst->kind = LDST_STORE_EXCLUSIVE;
      ldst->rs = (int) ((insn >> 16) & 0x1f);
    }
    return;
  }

  if((insn & 0x3a000000) == 0x28000000) { // opc 101 V 0 idx L imm7 Rt2 Rn Rt: register pair
    int idx = (int) ((insn >> 23) & 3);
    int opc = (int) (insn >> 30);
    bool load = (insn & (1u << 22)) != 0;
    ldst->simd = (insn & (1u << 26)) != 0;
    if(idx == 0) { // LDNP / STNP
      return;
    }
    if(ldst->simd) {
      if(opc == 3) {
        return;
      }
      ldst->size = 4 << opc;
    } else {
      if(opc != 0 && opc != 2) { // LDPSW, STGP
        return;
      }
      ldst->size = opc == 2 ? 8 : 4;
    }
    ldst->write = !load;
    if(idx != 1) {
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

  if((insn & 0x3b200000) == 0x38000000) { // size 111 V 00 opc 0 imm9 op2 Rn Rt
    int op2 = (int) ((insn >> 10) & 3);
    if(op2 == 2) { // LDTR / STTR
      return;
    }
    if(!single_register(insn, ldst)) {
      return;
    }
    if(op2 != 1) { // unscaled or pre-indexed; post-indexed accesses the base
      ldst->offset = sign_extend((insn >> 12) & 0x1ff, 9);
    }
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
        break;
      case 6:
        ldst->extend = EXTEND_SXTW;
        break;
      default: // UXTB, UXTH, SXTB, SXTH, SXTX
        return;
    }
    ldst->rm = (int) ((insn >> 16) & 0x1f);
    if(insn & (1u << 12)) {
      ldst->shift = log2_size(ldst->size);
    }
    ldst->kind = LDST_PLAIN;
    return;
  }

  // 0 Q 001100 0 L 000000 opcode size Rn Rt, and post-indexed 0 Q 001100 1 L 0 Rm opcode size Rn Rt:
  // multiple structures
  if((insn & 0xbfbf0000) == 0x0c000000 || (insn & 0xbfa00000) == 0x0c800000) {
    int count;
    switch((insn >> 12) & 0xf) {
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
      default: // LD2 / LD3 / LD4 and ST2 / ST3 / ST4 interleave
        return;
    }
    ldst->simd = true;
    ldst->write = (insn & (1u << 22)) == 0;
    ldst->size = (insn & (1u << 30)) ? 16 : 8;
    ldst->count = count;
    for(int i = 0; i < count; i++) {
      ldst->regs[i] = (rt + i) & 0x1f;
    }
    ldst->kind = LDST_PLAIN;
    return;
  }
  // literal loads, atomic memory operations, single structures, LDAPR and the rest
}
