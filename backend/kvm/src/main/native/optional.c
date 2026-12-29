#include "optional.h"

/*
 * This code runs in the library, and in the guest at EL1, see vectors.S: it is copied there with the vectors, so it may use
 * nothing outside of its section, neither data nor functions, and no register of the floating point unit.
 */

EL1 static uint32_t rol(uint32_t value, int bits) {
  return value << bits | value >> (32 - bits);
}

EL1 static uint32_t ror(uint32_t value, int bits) {
  return value >> bits | value << (32 - bits);
}

EL1 static uint32_t choose(uint32_t x, uint32_t y, uint32_t z) {
  return ((y ^ z) & x) ^ z;
}

EL1 static uint32_t majority(uint32_t x, uint32_t y, uint32_t z) {
  return (x & y) | ((x | y) & z);
}

EL1 static uint8_t gf_multiply(uint8_t a, uint8_t b) {
  uint8_t product = 0;
  for(; b; b >>= 1) {
    if(b & 1) {
      product ^= a;
    }
    a = (uint8_t) (a << 1 ^ (a & 0x80 ? 0x1b : 0));
  }
  return product;
}

EL1 void optional_create_boxes(t_aes_boxes *boxes) {
  uint8_t p = 1;
  uint8_t q = 1; // the inverse of p
  do {
    p = gf_multiply(p, 3);
    q = gf_multiply(q, 0xf6);
    uint8_t value = (uint8_t) (q ^ (q << 1 | q >> 7) ^ (q << 2 | q >> 6) ^ (q << 3 | q >> 5) ^ (q << 4 | q >> 4) ^ 0x63);
    boxes->encrypt[p] = value;
    boxes->decrypt[value] = p;
  } while(p != 1);
  boxes->encrypt[0] = 0x63;
  boxes->decrypt[0x63] = 0;
}

EL1 static t_vector aes_round(t_vector state, t_vector key, bool decrypt, const t_aes_boxes *boxes) {
  const uint8_t *box = decrypt ? boxes->decrypt : boxes->encrypt;
  t_vector result;
  for(int column = 0; column < 4; column++) {
    for(int row = 0; row < 4; row++) {
      int from = 4 * ((column + (decrypt ? 4 - row : row)) % 4) + row;
      result.b[4 * column + row] = box[state.b[from] ^ key.b[from]];
    }
  }
  return result;
}

/*
 * Each byte of a column times x
 */
EL1 static uint32_t aes_double(uint32_t column) {
  return (column & 0x7f7f7f7f) << 1 ^ (column >> 7 & 0x01010101) * 0x1b;
}

EL1 static t_vector aes_mix_columns(t_vector state, bool decrypt) {
  for(int i = 0; i < 4; i++) {
    uint32_t column = state.s[i];
    if(decrypt) { // which is the matrix of the other direction times that of 5, 0, 4, 0
      column ^= aes_double(aes_double(column ^ ror(column, 16)));
    }
    uint32_t doubled = aes_double(column);
    state.s[i] = doubled ^ ror(doubled, 8) ^ ror(column, 8) ^ ror(column, 16) ^ ror(column, 24);
  }
  return state;
}

EL1 static t_vector sha1_hash(int operation, t_vector x, uint32_t y, t_vector w) {
  for(int i = 0; i < 4; i++) {
    uint32_t t = operation == 0 ? choose(x.s[1], x.s[2], x.s[3]) : operation == 1 ? x.s[1] ^ x.s[2] ^ x.s[3] : majority(x.s[1], x.s[2], x.s[3]);
    y += rol(x.s[0], 5) + t + w.s[i];
    uint32_t next = x.s[3];
    x.s[3] = x.s[2];
    x.s[2] = rol(x.s[1], 30);
    x.s[1] = x.s[0];
    x.s[0] = y;
    y = next;
  }
  return x;
}

EL1 static t_vector sha256_hash(t_vector x, t_vector y, t_vector w, bool first) {
  for(int i = 0; i < 4; i++) {
    uint32_t t = y.s[3] + (ror(y.s[0], 6) ^ ror(y.s[0], 11) ^ ror(y.s[0], 25)) + choose(y.s[0], y.s[1], y.s[2]) + w.s[i];
    uint32_t e = x.s[3] + t;
    uint32_t a = t + (ror(x.s[0], 2) ^ ror(x.s[0], 13) ^ ror(x.s[0], 22)) + majority(x.s[0], x.s[1], x.s[2]);
    for(int j = 3; j > 0; j--) {
      x.s[j] = x.s[j - 1];
      y.s[j] = y.s[j - 1];
    }
    x.s[0] = a;
    y.s[0] = e;
  }
  return first ? x : y;
}

EL1 static t_vector sha256_schedule1(t_vector d, t_vector n, t_vector m) {
  t_vector result;
  for(int i = 0; i < 4; i++) {
    uint32_t w = i < 2 ? m.s[i + 2] : result.s[i - 2];
    result.s[i] = (ror(w, 17) ^ ror(w, 19) ^ w >> 10) + d.s[i] + (i < 3 ? n.s[i + 1] : m.s[0]);
  }
  return result;
}

EL1 static t_vector polynomial_multiply(uint64_t a, uint64_t b) {
  t_vector result = {.d = {0, 0}};
  for(int i = 0; i < 64; i++) {
    if(b >> i & 1) {
      result.d[0] ^= a << i;
      result.d[1] ^= i ? a >> (64 - i) : 0;
    }
  }
  return result;
}

EL1 bool optional_crypto(uint32_t insn, t_vector *v, const t_aes_boxes *boxes) {
  t_vector *rd = &v[insn & 0x1f];
  t_vector d = *rd;
  t_vector n = v[insn >> 5 & 0x1f];
  t_vector m = v[insn >> 16 & 0x1f];
  t_vector result = {.d = {0, 0}};
  switch(insn & 0xfffffc00) {
    case 0x4e284800: // AESE
    case 0x4e285800: // AESD
      *rd = aes_round(d, n, insn >> 12 & 1, boxes);
      return true;
    case 0x4e286800: // AESMC
    case 0x4e287800: // AESIMC
      *rd = aes_mix_columns(n, insn >> 12 & 1);
      return true;
    case 0x5e280800: // SHA1H
      result.s[0] = rol(n.s[0], 30);
      *rd = result;
      return true;
    case 0x5e281800: // SHA1SU1
      for(int i = 0; i < 4; i++) {
        result.s[i] = rol(d.s[i] ^ (i < 3 ? n.s[i + 1] : 0), 1);
      }
      result.s[3] ^= rol(result.s[0], 1);
      *rd = result;
      return true;
    case 0x5e282800: // SHA256SU0
      for(int i = 0; i < 4; i++) {
        uint32_t w = i < 3 ? d.s[i + 1] : n.s[0];
        result.s[i] = (ror(w, 7) ^ ror(w, 18) ^ w >> 3) + d.s[i];
      }
      *rd = result;
      return true;
    default:
      break;
  }
  switch(insn & 0xffe0fc00) {
    case 0x5e000000: // SHA1C
    case 0x5e001000: // SHA1P
    case 0x5e002000: // SHA1M
      *rd = sha1_hash(insn >> 12 & 3, d, n.s[0], m);
      return true;
    case 0x5e003000: // SHA1SU0
      result.d[0] = d.d[1] ^ d.d[0] ^ m.d[0];
      result.d[1] = n.d[0] ^ d.d[1] ^ m.d[1];
      *rd = result;
      return true;
    case 0x5e004000: // SHA256H
      *rd = sha256_hash(d, n, m, true);
      return true;
    case 0x5e005000: // SHA256H2
      *rd = sha256_hash(n, d, m, false);
      return true;
    case 0x5e006000: // SHA256SU1
      *rd = sha256_schedule1(d, n, m);
      return true;
    case 0x0ee0e000: // PMULL
    case 0x4ee0e000: // PMULL2
      *rd = polynomial_multiply(n.d[insn >> 30 & 1], m.d[insn >> 30 & 1]);
      return true;
    default:
      return false;
  }
}

EL1 static bool is_atomic(uint32_t insn) { // size 111 0 00 A R 1 Rs o3 opc 00 Rn Rt: LDADD to LDUMIN, SWP
  return (insn & 0x3f200c00) == 0x38200000 && (insn >> 12 & 0xf) <= 8;
}

EL1 static bool is_ldapr(uint32_t insn) {
  return (insn & 0x3ffffc00) == 0x38bfc000;
}

EL1 static bool is_cas(uint32_t insn) { // size 001000 1 L 1 Rs o0 11111 Rn Rt
  return (insn & 0x3fa07c00) == 0x08a07c00;
}

EL1 static bool is_casp(uint32_t insn) { // 0 sz 001000 0 L 1 Rs o0 11111 Rn Rt, of registers with even numbers
  return (insn & 0xbfa07c00) == 0x08207c00 && !(insn & 0x10001);
}

EL1 static bool is_unscaled(uint32_t insn) { // size 011001 opc 0 imm9 00 Rn Rt: STLUR, LDAPUR and LDAPURS
  int size = (int) (insn >> 30);
  int opc = (int) (insn >> 22 & 3);
  return (insn & 0x3f200c00) == 0x19000000 && !(size == 3 && opc >= 2) && !(size == 2 && opc == 3);
}

EL1 static bool is_authenticated(uint32_t insn) { // 11 111 0 00 M S 1 imm9 W 1 Rn Rt: LDRAA and LDRAB
  return (insn & 0xff200400) == 0xf8200400;
}

EL1 bool optional_access(uint32_t insn, t_optional_access *access) {
  access->rn = (int) (insn >> 5 & 0x1f);
  access->offset = 0;
  access->writeback = false;
  access->size = 1 << (insn >> 30);
  access->read = true;
  access->write = true;
  if(is_atomic(insn) || is_cas(insn)) {
    return true;
  }
  if(is_casp(insn)) {
    access->size = insn >> 30 & 1 ? 16 : 8;
    return true;
  }
  if(is_ldapr(insn)) {
    access->write = false;
    return true;
  }
  if(is_unscaled(insn)) {
    access->offset = (int64_t) ((uint64_t) insn << 43) >> 55;
    access->write = (insn >> 22 & 3) == 0;
    access->read = !access->write;
    return true;
  }
  if(is_authenticated(insn)) {
    access->offset = (int64_t) ((uint64_t) ((insn >> 13 & 0x200) | (insn >> 12 & 0x1ff)) << 54) >> 51;
    access->writeback = insn >> 11 & 1;
    access->write = false;
    return true;
  }
  return false;
}

EL1 static uint64_t combine(int operation, int size, uint64_t old, uint64_t operand) {
  int unused = 64 - 8 * size;
  int64_t signed_old = (int64_t) (old << unused) >> unused;
  int64_t signed_operand = (int64_t) (operand << unused) >> unused;
  uint64_t unsigned_operand = operand << unused >> unused;
  switch(operation) {
    case 0: return old + operand;                               // LDADD
    case 1: return old & ~operand;                              // LDCLR
    case 2: return old ^ operand;                               // LDEOR
    case 3: return old | operand;                               // LDSET
    case 4: return signed_old > signed_operand ? old : operand; // LDSMAX
    case 5: return signed_old < signed_operand ? old : operand; // LDSMIN
    case 6: return old > unsigned_operand ? old : operand;      // LDUMAX
    case 7: return old < unsigned_operand ? old : operand;      // LDUMIN
    default: return operand;                                    // SWP
  }
}

/*
 * x[31] is not that of the zero register: the snapshot of the registers has SP there.
 */
EL1 static uint64_t get_register(const uint64_t *x, uint32_t index) {
  return index == 31 ? 0 : x[index];
}

EL1 static void set_register(uint64_t *x, uint32_t index, uint64_t value) {
  if(index != 31) {
    x[index] = value;
  }
}

EL1 static uint64_t truncate(uint64_t value, int size) {
  return value << (64 - 8 * size) >> (64 - 8 * size);
}

EL1 static uint64_t load(const void *memory, int size) {
  switch(size) {
    case 1: return *(const volatile uint8_t *) memory;
    case 2: return *(const volatile uint16_t *) memory;
    case 4: return *(const volatile uint32_t *) memory;
    default: return *(const volatile uint64_t *) memory;
  }
}

EL1 static void store(void *memory, int size, uint64_t value) {
  switch(size) {
    case 1: *(volatile uint8_t *) memory = (uint8_t) value; break;
    case 2: *(volatile uint16_t *) memory = (uint16_t) value; break;
    case 4: *(volatile uint32_t *) memory = (uint32_t) value; break;
    default: *(volatile uint64_t *) memory = value; break;
  }
}

EL1 void optional_load_store(uint32_t insn, uint64_t *x, void *memory) {
  uint32_t rt = insn & 0x1f;
  uint32_t rs = insn >> 16 & 0x1f;
  int size = 1 << (insn >> 30);
  if(is_casp(insn)) {
    size = insn >> 30 & 1 ? 8 : 4;
    char *second = (char *) memory + size;
    uint64_t old = load(memory, size);
    uint64_t old_second = load(second, size);
    if(old == truncate(get_register(x, rs), size) && old_second == truncate(get_register(x, rs + 1), size)) {
      store(memory, size, get_register(x, rt));
      store(second, size, get_register(x, rt + 1));
    }
    set_register(x, rs, old);
    set_register(x, rs + 1, old_second);
    return;
  }
  if(is_unscaled(insn) && !(insn >> 22 & 3)) { // STLUR
    store(memory, size, get_register(x, rt));
    return;
  }
  uint64_t old = load(memory, size);
  if(is_cas(insn)) {
    if(old == truncate(get_register(x, rs), size)) {
      store(memory, size, get_register(x, rt));
    }
    set_register(x, rs, old);
    return;
  }
  if(is_atomic(insn)) {
    store(memory, size, combine((int) (insn >> 12 & 0xf), size, old, get_register(x, rs)));
  } else if(is_unscaled(insn) && insn >> 23 & 1) { // LDAPURS, to 64 bits or to 32
    int unused = 64 - 8 * size;
    old = (uint64_t) ((int64_t) (old << unused) >> unused);
    if(insn >> 22 & 1) {
      old = (uint32_t) old;
    }
  }
  set_register(x, rt, old);
}

/*
 * PACIA to AUTDB leave the pointer as it is, as on a CPU that has them and is not given the keys. XPACI and XPACD strip what is
 * above the bits of an address, and PACGA makes a signature in the upper half, which is up to the CPU. x[31] is SP.
 */
EL1 static bool sign_pointer(uint32_t insn, uint64_t *x) {
  uint32_t rd = insn & 0x1f;
  uint32_t rn = insn >> 5 & 0x1f;
  if((insn & 0xffff0000) == 0xdac10000) {
    uint32_t opcode = insn >> 10 & 0x3f;
    if(opcode >= 8 && (rn != 31 || opcode > 17)) {
      return false;
    }
    if(opcode >= 16) {
      uint64_t signature = (1ULL << 55) - (1ULL << OPTIONAL_ADDRESS_BITS);
      uint64_t pointer = get_register(x, rd);
      set_register(x, rd, pointer >> 55 & 1 ? pointer | signature : pointer & ~signature);
    }
    return true;
  }
  if((insn & 0xffe0fc00) == 0x9ac03000) { // PACGA Xd, Xn, Xm|SP
    uint64_t modifier = x[insn >> 16 & 0x1f] * 0x9e3779b97f4a7c15ULL;
    uint64_t hash = (get_register(x, rn) ^ (modifier << 31 | modifier >> 33)) * 0xbf58476d1ce4e5b9ULL;
    set_register(x, rd, hash & 0xffffffff00000000ULL);
    return true;
  }
  return false;
}

/*
 * BRAA, BLRAA, RETAA and those with the other key or without a modifier
 */
EL1 static bool branch_authenticated(uint32_t insn, uint64_t *x, uint64_t *pc) {
  bool ret = (insn & 0xfffffbff) == 0xd65f0bff;
  if(!ret && (insn & 0xffdff800) != 0xd71f0800 && (insn & 0xffdff81f) != 0xd61f081f) {
    return false;
  }
  uint64_t target = get_register(x, ret ? 30 : insn >> 5 & 0x1f);
  if(!ret && insn >> 21 & 1) {
    x[30] = *pc + 4;
  }
  *pc = target;
  return true;
}

/*
 * Whether stage 1 lets EL0 access the address
 */
EL1 static bool is_accessible(uint64_t address, bool write) {
  uint64_t par;
  if(write) {
    __asm__ volatile("at s1e0w, %1\n isb\n mrs %0, par_el1" : "=r"(par) : "r"(address));
  } else {
    __asm__ volatile("at s1e0r, %1\n isb\n mrs %0, par_el1" : "=r"(par) : "r"(address));
  }
  return !(par & 1);
}

EL1 bool optional_run_general(uint32_t insn, uint64_t *x, uint64_t *pc, bool watching) {
  if(branch_authenticated(insn, x, pc)) {
    return true;
  }
  t_optional_access access;
  if(optional_access(insn, &access)) {
    uint64_t address = x[access.rn] + access.offset;
    if(watching || (address & 0xf) + access.size > 16 || (access.read && !is_accessible(address, false)) || (access.write && !is_accessible(address, true))) {
      return false;
    }
    if(access.writeback) {
      x[access.rn] = address;
    }
    optional_load_store(insn, x, (void *) address);
  } else if(!sign_pointer(insn, x)) {
    return false;
  }
  *pc += 4;
  return true;
}
