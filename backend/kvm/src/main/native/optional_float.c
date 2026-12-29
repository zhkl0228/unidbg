#include <string.h>

#include "optional.h"

/*
 * A number of half precision is computed as one of double precision by this CPU, with the FPCR of the guest, and rounded to half
 * precision by its FCVT. That rounds once only: a sum, a difference and a product are exact in double precision, a quotient and a
 * root are never as close to the middle of two numbers as the first rounding could put them, and what is left is computed as an
 * integer, see round_to_odd. FPSR collects the exceptions as it does in the guest.
 */

#define FPCR_DN (1u << 25)
#define FPCR_MODES (0x7u << 22 | FPCR_DN) // RMode, FZ and DN. AHP has no effect on arithmetic
#define FPSR_IOC 1u
#define FPSR_QC (1u << 27)

#define HALF_NAN 0x7e00
#define HALF_INFINITY 0x7c00
#define HALF_SIGN 0x8000

static void set_fpcr(uint64_t value) {
  __asm__ volatile("msr fpcr, %0\n isb" : : "r"(value));
}

static uint64_t get_fpcr() {
  uint64_t value;
  __asm__ volatile("mrs %0, fpcr" : "=r"(value));
  return value;
}

static void set_fpsr(uint64_t value) {
  __asm__ volatile("msr fpsr, %0" : : "r"(value));
}

static uint32_t get_fpsr() {
  uint64_t value;
  __asm__ volatile("mrs %0, fpsr" : "=r"(value));
  return (uint32_t) value;
}

static void raise(uint32_t exceptions) {
  set_fpsr(get_fpsr() | exceptions);
}

static double widen(uint16_t half) {
  double result;
  __asm__ volatile("fmov %s0, %w1\n fcvt %d0, %h0" : "=w"(result) : "r"((uint32_t) half));
  return result;
}

static uint16_t narrow(double value) {
  uint32_t half;
  double unused;
  __asm__ volatile("fcvt %h1, %d2\n fmov %w0, %s1" : "=r"(half), "=&w"(unused) : "w"(value));
  return (uint16_t) half;
}

#define UNARY(name) static double name(double a) { double r; __asm__ volatile(#name " %d0, %d1" : "=w"(r) : "w"(a)); return r; }
#define BINARY(name) static double name(double a, double b) { double r; __asm__ volatile(#name " %d0, %d1, %d2" : "=w"(r) : "w"(a), "w"(b)); return r; }

UNARY(fsqrt)
UNARY(frintn)
UNARY(frintp)
UNARY(frintm)
UNARY(frintz)
UNARY(frinta)
UNARY(frintx)
UNARY(frinti)
UNARY(frecpe)
UNARY(frsqrte)
BINARY(fadd)
BINARY(fsub)
BINARY(fmul)
BINARY(fdiv)
BINARY(fmax)
BINARY(fmin)
BINARY(fmulx)

static double fmadd(double n, double m, double a) {
  double result;
  __asm__ volatile("fmadd %d0, %d1, %d2, %d3" : "=w"(result) : "w"(n), "w"(m), "w"(a));
  return result;
}

static float fmadd_single(float n, float m, float a) {
  float result;
  __asm__ volatile("fmadd %s0, %s1, %s2, %s3" : "=w"(result) : "w"(n), "w"(m), "w"(a));
  return result;
}

static float fadd_single(float n, float m) {
  float result;
  __asm__ volatile("fadd %s0, %s1, %s2" : "=w"(result) : "w"(n), "w"(m));
  return result;
}

static uint32_t compare(double a, double b, bool signaling) {
  uint64_t nzcv;
  if(signaling) {
    __asm__ volatile("fcmpe %d1, %d2\n mrs %0, nzcv" : "=r"(nzcv) : "w"(a), "w"(b) : "cc");
  } else {
    __asm__ volatile("fcmp %d1, %d2\n mrs %0, nzcv" : "=r"(nzcv) : "w"(a), "w"(b) : "cc");
  }
  return (uint32_t) nzcv;
}

static bool is_nan(uint16_t half) {
  return (half & 0x7fff) > HALF_INFINITY;
}

static bool is_quiet(uint16_t half) {
  return is_nan(half) && (half & 0x200);
}

static bool is_infinity(uint16_t half) {
  return (half & 0x7fff) == HALF_INFINITY;
}

static bool is_zero(uint16_t half) {
  return !(half & 0x7fff);
}

/*
 * Whether one is a NaN, and the one that is the result then: a signaling one first.
 */
static bool process_nans(const uint16_t *operands, int count, uint16_t *result) {
  for(int quiet = 0; quiet < 2; quiet++) {
    for(int i = 0; i < count; i++) {
      if(is_nan(operands[i]) && (quiet || !is_quiet(operands[i]))) {
        if(!quiet) {
          raise(FPSR_IOC);
        }
        *result = get_fpcr() & FPCR_DN ? HALF_NAN : operands[i] | 0x200;
        return true;
      }
    }
  }
  return false;
}

static double power_of_two(int exponent) {
  union { uint64_t bits; double value; } power = {.bits = (uint64_t) (1023 + exponent) << 52};
  return power.value;
}

/*
 * The number magnitude * 2^exponent with 53 bits, the last of which is set when there is more below it. Rounded again to at most
 * 51 bits it gives what the exact number does.
 */
static double round_to_odd(bool negative, unsigned __int128 magnitude, int exponent) {
  while(magnitude >> 53) {
    int shift = magnitude >> 85 ? 32 : 1;
    unsigned __int128 lost = magnitude & (((unsigned __int128) 1 << shift) - 1);
    magnitude = magnitude >> shift | (lost != 0);
    exponent += shift;
  }
  double value = (double) (int64_t) (uint64_t) magnitude * power_of_two(exponent);
  return negative ? -value : value;
}

/*
 * A finite number in units of 2^-24
 */
static int64_t to_fixed(uint16_t half) {
  int exponent = half >> 10 & 0x1f;
  int64_t value = half & 0x3ff;
  if(exponent) {
    value = (value | 0x400) << (exponent - 1);
  }
  return half & HALF_SIGN ? -value : value;
}

/*
 * (a + n * m) * 2^scale of numbers that are no NaN
 */
static uint16_t multiply_add(uint16_t a, uint16_t n, uint16_t m, int scale) {
  if(!is_infinity(a) && !is_infinity(n) && !is_infinity(m)) {
    __int128 sum = (__int128) to_fixed(n) * to_fixed(m) + (__int128) to_fixed(a) * (1 << 24);
    if(sum) {
      return narrow(round_to_odd(sum < 0, (unsigned __int128) (sum < 0 ? -sum : sum), scale - 48));
    }
  }
  return narrow(fmadd(widen(n), widen(m), widen(a))); // exact, or invalid
}

static uint16_t fused(uint16_t a, uint16_t n, uint16_t m) {
  uint16_t operands[] = {a, n, m};
  uint16_t result;
  bool invalid = (is_infinity(n) && is_zero(m)) || (is_zero(n) && is_infinity(m));
  if(process_nans(operands, 3, &result)) {
    if(is_quiet(a) && invalid) {
      raise(FPSR_IOC);
      return HALF_NAN;
    }
    return result;
  }
  return multiply_add(a, n, m, 0);
}

enum { ADD, SUB, MUL, DIV, MAX, MIN, MAXNM, MINNM, NMUL, MULX, ABD, RECPS, RSQRTS, CMEQ, CMGE, CMGT, ACGE, ACGT, MLA, MLS };

/*
 * d is only used by MLA and MLS.
 */
static uint16_t binary(int operation, uint16_t d, uint16_t n, uint16_t m) {
  switch(operation) {
    case CMEQ: return compare(widen(n), widen(m), false) >> 30 & 1 ? 0xffff : 0;
    case MLA: return fused(d, n, m);
    case MLS: return fused(d, n ^ HALF_SIGN, m);
    default: break;
  }
  if(operation == CMGE || operation == CMGT || operation == ACGE || operation == ACGT) {
    uint16_t mask = operation == CMGE || operation == CMGT ? 0xffff : 0x7fff;
    uint32_t nzcv = compare(widen(n & mask), widen(m & mask), true);
    bool less = nzcv >> 31 != (nzcv >> 28 & 1); // or not ordered
    bool equal = nzcv >> 30 & 1;
    return less || (equal && (operation == CMGT || operation == ACGT)) ? 0 : 0xffff;
  }
  if(operation == RECPS || operation == RSQRTS) {
    n ^= HALF_SIGN;
  }
  if(operation == MAXNM || operation == MINNM) { // a quiet NaN is no number
    uint16_t least = operation == MAXNM ? HALF_SIGN | HALF_INFINITY : HALF_INFINITY;
    if(is_quiet(n) && !is_quiet(m)) {
      n = least;
    } else if(is_quiet(m) && !is_quiet(n)) {
      m = least;
    }
  }
  uint16_t operands[] = {n, m};
  uint16_t result;
  if(!process_nans(operands, 2, &result)) {
    bool invalid = (is_infinity(n) && is_zero(m)) || (is_zero(n) && is_infinity(m));
    switch(operation) {
      case ADD: result = narrow(fadd(widen(n), widen(m))); break;
      case SUB:
      case ABD: result = narrow(fsub(widen(n), widen(m))); break;
      case MUL:
      case NMUL: result = narrow(fmul(widen(n), widen(m))); break;
      case DIV: result = narrow(fdiv(widen(n), widen(m))); break;
      case MAX:
      case MAXNM: result = narrow(fmax(widen(n), widen(m))); break;
      case MIN:
      case MINNM: result = narrow(fmin(widen(n), widen(m))); break;
      case MULX: result = narrow(fmulx(widen(n), widen(m))); break;
      case RECPS: result = invalid ? 0x4000 : multiply_add(0x4000, n, m, 0); break;   // 2 - n * m
      default: result = invalid ? 0x3e00 : multiply_add(0x4200, n, m, -1); break;     // (3 - n * m) / 2
    }
  }
  return operation == NMUL ? result ^ HALF_SIGN : operation == ABD ? result & 0x7fff : result;
}

enum { ABS, NEG, SQRT, RINTN, RINTP, RINTM, RINTZ, RINTA, RINTX, RINTI, RECPE, RSQRTE, RECPX };

static uint16_t unary(int operation, uint16_t n) {
  if(operation == ABS) {
    return n & 0x7fff;
  }
  if(operation == NEG) {
    return n ^ HALF_SIGN;
  }
  uint16_t result;
  if(process_nans(&n, 1, &result)) {
    return result;
  }
  double value = widen(n);
  switch(operation) {
    case SQRT: return narrow(fsqrt(value));
    case RINTN: return narrow(frintn(value));
    case RINTP: return narrow(frintp(value));
    case RINTM: return narrow(frintm(value));
    case RINTZ: return narrow(frintz(value));
    case RINTA: return narrow(frinta(value));
    case RINTX: return narrow(frintx(value));
    case RINTI: return narrow(frinti(value));
    case RECPE: return narrow(frecpe(value));
    case RSQRTE: return narrow(frsqrte(value));
    default: return (n & HALF_SIGN) | (n >> 10 & 0x1f ? ~n & 0x7c00 : 0x7800); // FRECPX
  }
}

enum { TIES_EVEN, UP, DOWN, ZERO, TIES_AWAY };

#define CONVERT(instruction, size) __asm__ volatile(instruction " %" size "0, %d1" : "=r"(result) : "w"(value)); break
#define CONVERSIONS(name, size) \
static uint64_t name(double value, bool is_signed, int rounding) { \
  uint64_t result; \
  switch(rounding << 1 | !is_signed) { \
    case TIES_EVEN << 1: CONVERT("fcvtns", size); \
    case TIES_EVEN << 1 | 1: CONVERT("fcvtnu", size); \
    case UP << 1: CONVERT("fcvtps", size); \
    case UP << 1 | 1: CONVERT("fcvtpu", size); \
    case DOWN << 1: CONVERT("fcvtms", size); \
    case DOWN << 1 | 1: CONVERT("fcvtmu", size); \
    case ZERO << 1: CONVERT("fcvtzs", size); \
    case ZERO << 1 | 1: CONVERT("fcvtzu", size); \
    case TIES_AWAY << 1: CONVERT("fcvtas", size); \
    default: CONVERT("fcvtau", size); \
  } \
  return result; \
}

CONVERSIONS(convert32, "w")
CONVERSIONS(convert64, "x")

static uint64_t to_integer(uint16_t half, bool is_signed, int rounding, int bits, int fraction_bits) {
  double value = widen(half) * power_of_two(fraction_bits);
  if(bits == 64) {
    return convert64(value, is_signed, rounding);
  }
  if(bits == 32) {
    return (uint32_t) convert32(value, is_signed, rounding);
  }
  uint32_t before = get_fpsr();
  uint64_t result = convert64(value, is_signed, rounding);
  int64_t least = is_signed ? -0x8000 : 0;
  int64_t most = is_signed ? 0x7fff : 0xffff;
  bool below = is_signed && (int64_t) result < least;
  bool above = is_signed ? (int64_t) result > most : result > (uint64_t) most;
  if(below || above) { // out of range is invalid, and not inexact
    set_fpsr(before | FPSR_IOC);
    return (uint16_t) (below ? least : most);
  }
  return (uint16_t) result;
}

static uint16_t from_integer(uint64_t value, bool is_signed, int fraction_bits) {
  bool negative = is_signed && (int64_t) value < 0;
  return narrow(round_to_odd(negative, negative ? -value : value, -fraction_bits));
}

/*
 * An immediate of 8 bits: a sign, 3 bits of the exponent and 4 of the fraction
 */
static uint16_t expand_immediate(uint32_t imm8) {
  uint32_t exponent = (imm8 & 0x40 ? 0x0c : 0x10) | (imm8 >> 4 & 3);
  return (uint16_t) ((imm8 & 0x80) << 8 | exponent << 10 | (imm8 & 0xf) << 6);
}

static bool holds(uint32_t condition, uint32_t nzcv) {
  bool n = nzcv >> 31 & 1;
  bool z = nzcv >> 30 & 1;
  bool c = nzcv >> 29 & 1;
  bool v = nzcv >> 28 & 1;
  bool result;
  switch(condition >> 1) {
    case 0: result = z; break;
    case 1: result = c; break;
    case 2: result = n; break;
    case 3: result = v; break;
    case 4: result = c && !z; break;
    case 5: result = n == v; break;
    case 6: result = n == v && !z; break;
    default: return true;
  }
  return condition & 1 ? !result : result;
}

static void set_half(t_vector *vector, uint16_t half) {
  t_vector result = {.d = {half, 0}};
  *vector = result;
}

static void set_general(t_optional_state *state, uint32_t index, uint64_t value) {
  if(index != 31) {
    state->x[index] = value;
  }
}

/*
 * Those of the floating point unit: x x x 11110 11 ..., and 000 11111 11 ... for the ones with three operands
 */
static bool run_scalar(uint32_t insn, t_optional_state *state) {
  uint32_t rd = insn & 0x1f;
  uint32_t rn = insn >> 5 & 0x1f;
  uint16_t n = state->v[rn].h[0];
  uint16_t m = state->v[insn >> 16 & 0x1f].h[0];
  uint32_t condition = insn >> 12 & 0xf;
  if((insn & 0xffc00000) == 0x1fc00000) { // FMADD, FMSUB, FNMADD, FNMSUB
    uint16_t a = state->v[insn >> 10 & 0x1f].h[0];
    bool negate_a = insn >> 21 & 1;
    bool negate_n = negate_a != (insn >> 15 & 1);
    set_half(&state->v[rd], fused(negate_a ? a ^ HALF_SIGN : a, negate_n ? n ^ HALF_SIGN : n, m));
    return true;
  }
  if((insn & 0x7fe0fc00) == 0x1ee00000) { // conversions, and FMOV of a general register
    bool is64 = insn >> 31;
    uint32_t rounding = insn >> 19 & 3;
    uint32_t opcode = insn >> 16 & 7;
    if(rounding && opcode > 1) {
      return false;
    }
    uint64_t general = is64 ? state->x[rn] : opcode == 2 ? (uint64_t) (int64_t) (int32_t) state->x[rn] : (uint32_t) state->x[rn];
    switch(opcode) {
      case 2:
      case 3: set_half(&state->v[rd], from_integer(general, opcode == 2, 0)); break;
      case 4:
      case 5: set_general(state, rd, to_integer(n, opcode == 4, TIES_AWAY, is64 ? 64 : 32, 0)); break;
      case 6: set_general(state, rd, n); break;
      case 7: set_half(&state->v[rd], (uint16_t) general); break;
      default: set_general(state, rd, to_integer(n, opcode == 0, (int) rounding, is64 ? 64 : 32, 0)); break;
    }
    return true;
  }
  if((insn & 0x7fe00000) == 0x1ec00000) { // the same with a fraction in the general register
    bool is64 = insn >> 31;
    int fraction_bits = 64 - (int) (insn >> 10 & 0x3f);
    uint32_t operation = insn >> 16 & 0x1f;
    if(!is64 && fraction_bits > 32) {
      return false;
    }
    if(operation == 0x18 || operation == 0x19) {
      set_general(state, rd, to_integer(n, operation == 0x18, ZERO, is64 ? 64 : 32, fraction_bits));
      return true;
    }
    if(operation == 2 || operation == 3) {
      uint64_t general = is64 ? state->x[rn] : operation == 2 ? (uint64_t) (int64_t) (int32_t) state->x[rn] : (uint32_t) state->x[rn];
      set_half(&state->v[rd], from_integer(general, operation == 2, fraction_bits));
      return true;
    }
    return false;
  }
  if((insn & 0xffe07c00) == 0x1ee04000) { // one operand
    static const int operations[] = {-1, ABS, NEG, SQRT, -1, -1, -1, -1, RINTN, RINTP, RINTM, RINTZ, RINTA, -1, RINTX, RINTI};
    uint32_t opcode = insn >> 15 & 0x3f;
    if(!opcode) { // FMOV
      set_half(&state->v[rd], n);
      return true;
    }
    if(opcode > 15 || operations[opcode] < 0) {
      return false;
    }
    set_half(&state->v[rd], unary(operations[opcode], n));
    return true;
  }
  if((insn & 0xffe0fc07) == 0x1ee02000) { // FCMP, FCMPE
    state->nzcv = compare(widen(n), insn & 8 ? 0 : widen(m), insn >> 4 & 1);
    return true;
  }
  if((insn & 0xffe01fe0) == 0x1ee01000) { // FMOV of an immediate
    set_half(&state->v[rd], expand_immediate(insn >> 13 & 0xff));
    return true;
  }
  switch(insn & 0xffe00c00) {
    case 0x1ee00400: // FCCMP, FCCMPE
      state->nzcv = holds(condition, state->nzcv) ? compare(widen(n), widen(m), insn >> 4 & 1) : (insn & 0xf) << 28;
      return true;
    case 0x1ee00800: // two operands, in the order of the enum
      if(condition > NMUL) {
        return false;
      }
      static const int operations[] = {MUL, DIV, ADD, SUB, MAX, MIN, MAXNM, MINNM, NMUL};
      set_half(&state->v[rd], binary(operations[condition], 0, n, m));
      return true;
    case 0x1ee00c00: // FCSEL
      set_half(&state->v[rd], holds(condition, state->nzcv) ? n : m);
      return true;
    default:
      return false;
  }
}

/*
 * Has each element of the result made of those of the operands
 */
static void run_binary(t_optional_state *state, uint32_t insn, int operation, int count, int index) {
  t_vector d = state->v[insn & 0x1f];
  t_vector n = state->v[insn >> 5 & 0x1f];
  t_vector m = state->v[insn >> 16 & (index < 0 ? 0x1f : 0xf)];
  t_vector result = {.d = {0, 0}};
  for(int i = 0; i < count; i++) {
    result.h[i] = binary(operation, d.h[i], n.h[i], m.h[index < 0 ? i : index]);
  }
  state->v[insn & 0x1f] = result;
}

static void run_pairs(t_optional_state *state, uint32_t insn, int operation, int count) {
  uint16_t elements[16];
  memcpy(elements, state->v[insn >> 5 & 0x1f].h, count * sizeof(uint16_t));
  memcpy(elements + count, state->v[insn >> 16 & 0x1f].h, count * sizeof(uint16_t));
  t_vector result = {.d = {0, 0}};
  for(int i = 0; i < count; i++) {
    result.h[i] = binary(operation, 0, elements[2 * i], elements[2 * i + 1]);
  }
  state->v[insn & 0x1f] = result;
}

static uint16_t reduce(int operation, const uint16_t *elements, int count) {
  if(count == 1) {
    return elements[0];
  }
  uint16_t low = reduce(operation, elements, count / 2);
  return binary(operation, 0, low, reduce(operation, elements + count / 2, count / 2));
}

/*
 * Those of the vector registers, of a whole one or of its first element: x x x 0111x ...
 */
static bool run_vector(uint32_t insn, t_optional_state *state) {
  bool scalar = (insn >> 28 & 5) == 5; // 01x1111x
  bool u = insn >> 29 & 1;
  bool a = insn >> 23 & 1;
  int count = scalar ? 1 : insn >> 30 & 1 ? 8 : 4;
  t_vector *rd = &state->v[insn & 0x1f];
  t_vector n = state->v[insn >> 5 & 0x1f];
  uint32_t vector = scalar ? insn & 0xafffffff : insn & 0xbfffffff; // without Q, or as if it had not been set for one element
  if(scalar && !(insn >> 30 & 1)) {
    return false;
  }
  if((vector & 0x9f60c400) == 0x0e400400) { // three registers
    static const int8_t operations[] = {
        MAXNM, MLA, ADD, MULX, CMEQ, -1, MAX, RECPS, MINNM, MLS, SUB, -1, -1, -1, MIN, RSQRTS,
        MAXNM, -1, ADD, MUL, CMGE, ACGE, MAX, DIV, MINNM, -1, ABD, -1, CMGT, ACGT, MIN, -1};
    int opcode = (int) (insn >> 11 & 7);
    int operation = operations[u << 4 | a << 3 | opcode];
    bool pairs = u && (opcode == 0 || opcode == 6 || (opcode == 2 && !a));
    bool has_scalar = operation == MULX || operation == RECPS || operation == RSQRTS || (operation >= CMEQ && operation <= ACGT) || operation == ABD;
    if(operation < 0 || (scalar && !has_scalar)) {
      return false;
    }
    if(pairs) {
      run_pairs(state, insn, operation, count);
    } else {
      run_binary(state, insn, operation, count, -1);
    }
    return true;
  }
  if((vector & 0x9fc00400) == 0x0f000000) { // one element of the last register
    int opcode = (int) (insn >> 12 & 0xf);
    int operation = opcode == 9 ? u ? MULX : MUL : u ? -1 : opcode == 1 ? MLA : opcode == 5 ? MLS : -1;
    if(operation < 0) {
      return false;
    }
    run_binary(state, insn, operation, count, (int) ((insn >> 11 & 1) << 2 | (insn >> 20 & 3)));
    return true;
  }
  t_vector result = {.d = {0, 0}};
  if((vector & 0x9ff8fc00) == 0x0f00fc00 && !scalar && !u) { // FMOV of an immediate
    for(int i = 0; i < count; i++) {
      result.h[i] = expand_immediate((insn >> 11 & 0xe0) | (insn >> 5 & 0x1f));
    }
    *rd = result;
    return true;
  }
  if((vector & 0x9ff0fc00) == 0x0f10e400 || (vector & 0x9ff0fc00) == 0x0f10fc00) { // conversions with a fraction
    int fraction_bits = 32 - (int) (insn >> 16 & 0x1f);
    for(int i = 0; i < count; i++) {
      if(insn >> 12 & 1) {
        result.h[i] = (uint16_t) to_integer(n.h[i], !u, ZERO, 16, fraction_bits);
      } else {
        result.h[i] = from_integer(u ? n.h[i] : (uint64_t) (int64_t) (int16_t) n.h[i], !u, fraction_bits);
      }
    }
    *rd = result;
    return true;
  }
  if((vector & 0x9f7e0c00) == 0x0e780800) { // two registers
    uint32_t opcode = (uint32_t) a << 5 | (insn >> 12 & 0x1f);
    int operation = -1;
    switch(opcode) {
      case 0x2c: operation = u ? CMGE : CMGT; break;
      case 0x2d: operation = u ? CMGE : CMEQ; break; // FCMLE has them the other way round
      case 0x2e: operation = u ? -1 : CMGT; break;   // so has FCMLT
      default: break;
    }
    if(opcode >= 0x2c && opcode <= 0x2e) {
      if(operation < 0) {
        return false;
      }
      bool swapped = opcode == 0x2e || (opcode == 0x2d && u);
      for(int i = 0; i < count; i++) {
        result.h[i] = swapped ? binary(operation, 0, 0, n.h[i]) : binary(operation, 0, n.h[i], 0);
      }
      *rd = result;
      return true;
    }
    int rounding = opcode == 0x1a ? TIES_EVEN : opcode == 0x3a ? UP : opcode == 0x1b ? DOWN : opcode == 0x3b ? ZERO : opcode == 0x1c ? TIES_AWAY : -1;
    if(rounding >= 0 || opcode == 0x1d) {
      for(int i = 0; i < count; i++) {
        result.h[i] = rounding >= 0 ? (uint16_t) to_integer(n.h[i], !u, rounding, 16, 0)
                                    : from_integer(u ? n.h[i] : (uint64_t) (int64_t) (int16_t) n.h[i], !u, 0);
      }
      *rd = result;
      return true;
    }
    switch(opcode) {
      case 0x2f: operation = u ? NEG : ABS; break;
      case 0x18: operation = u ? RINTA : RINTN; break;
      case 0x38: operation = u ? -1 : RINTP; break;
      case 0x19: operation = u ? RINTX : RINTM; break;
      case 0x39: operation = u ? RINTI : RINTZ; break;
      case 0x3d: operation = u ? RSQRTE : RECPE; break;
      case 0x3f: operation = u ? SQRT : RECPX; break;
      default: break;
    }
    bool has_scalar = operation == RECPE || operation == RSQRTE || operation == RECPX;
    if(operation < 0 || (scalar ? !has_scalar : operation == RECPX)) {
      return false;
    }
    for(int i = 0; i < count; i++) {
      result.h[i] = unary(operation, n.h[i]);
    }
    *rd = result;
    return true;
  }
  int operation;
  switch(vector & 0xbffffc00) { // all elements of a vector, or the first two of one
    case 0x0e30d800: operation = scalar ? ADD : -1; break;
    case 0x0e30f800: operation = MAX; break;
    case 0x0e30c800: operation = MAXNM; break;
    case 0x0eb0f800: operation = MIN; break;
    case 0x0eb0c800: operation = MINNM; break;
    default: return false;
  }
  if(operation < 0) {
    return false;
  }
  set_half(rd, reduce(operation, n.h, scalar ? 2 : count));
  return true;
}

static int64_t get_signed(const t_vector *vector, int size, int i) {
  return size == 2 ? (int16_t) vector->h[i] : (int32_t) vector->s[i];
}

/*
 * SQRDMLAH and SQRDMLSH, by a register or by one element
 */
static bool run_rounding_multiply(uint32_t insn, t_optional_state *state) {
  bool scalar = insn >> 28 & 1;
  bool by_element = insn >> 24 & 1;
  uint32_t vector = insn & 0xafffffff;
  int size = 1 << (insn >> 22 & 3);
  bool subtract;
  if((vector & 0xaf20f400) == 0x2e008400 && !by_element) {
    subtract = insn >> 11 & 1;
  } else if((vector & 0xaf00d400) == 0x2f00d000 && by_element) {
    subtract = insn >> 13 & 1;
  } else {
    return false;
  }
  if((size != 2 && size != 4) || (scalar && !(insn >> 30 & 1))) {
    return false;
  }
  t_vector d = state->v[insn & 0x1f];
  t_vector n = state->v[insn >> 5 & 0x1f];
  t_vector m = state->v[insn >> 16 & (by_element && size == 2 ? 0xf : 0x1f)];
  int index = size == 2 ? (int) ((insn >> 11 & 1) << 2 | (insn >> 20 & 3)) : (int) ((insn >> 11 & 1) << 1 | (insn >> 21 & 1));
  int count = scalar ? 1 : (insn >> 30 & 1 ? 16 : 8) / size;
  int bits = size * 8;
  int64_t most = (1LL << (bits - 1)) - 1;
  t_vector result = {.d = {0, 0}};
  for(int i = 0; i < count; i++) {
    __int128 product = (__int128) get_signed(&n, size, i) * get_signed(&m, size, by_element ? index : i) * 2;
    __int128 sum = (__int128) get_signed(&d, size, i) * ((__int128) 1 << bits) + (subtract ? -product : product) + ((__int128) 1 << (bits - 1));
    int64_t value = (int64_t) (sum >> bits);
    if(value > most || value < -most - 1) {
      value = value > most ? most : -most - 1;
      raise(FPSR_QC);
    }
    if(size == 2) {
      result.h[i] = (uint16_t) value;
    } else {
      result.s[i] = (uint32_t) value;
    }
  }
  state->v[insn & 0x1f] = result;
  return true;
}

static uint64_t get_element(const t_vector *vector, int size, int i) {
  return size == 2 ? vector->h[i] : size == 4 ? vector->s[i] : vector->d[i];
}

/*
 * a + n * m of any precision, or a + m with a NULL for n
 */
static uint64_t add_complex(int size, uint64_t a, const uint64_t *n, uint64_t m) {
  if(size == 2) {
    return n ? fused((uint16_t) a, (uint16_t) *n, (uint16_t) m) : binary(ADD, 0, (uint16_t) a, (uint16_t) m);
  }
  if(size == 4) {
    union { uint32_t bits; float value; } x = {(uint32_t) a}, y = {n ? (uint32_t) *n : 0}, z = {(uint32_t) m}, result;
    result.value = n ? fmadd_single(y.value, z.value, x.value) : fadd_single(x.value, z.value);
    return result.bits;
  }
  union { uint64_t bits; double value; } x = {a}, y = {n ? *n : 0}, z = {m}, result;
  result.value = n ? fmadd(y.value, z.value, x.value) : fadd(x.value, z.value);
  return result.bits;
}

/*
 * FCMLA and FCADD: the elements are the real and the imaginary parts of numbers, turned by a multiple of 90 degrees
 */
static bool run_complex(uint32_t insn, t_optional_state *state) {
  int size = 1 << (insn >> 22 & 3);
  bool q = insn >> 30 & 1;
  bool add = false;
  int index = -1;
  int quarters;
  if((insn & 0xbf20ec00) == 0x2e00e400) { // FCADD
    add = true;
    quarters = insn >> 12 & 1 ? 3 : 1;
  } else if((insn & 0xbf20e400) == 0x2e00c400) {
    quarters = (int) (insn >> 11 & 3);
  } else if((insn & 0xbf009400) == 0x2f001000) {
    quarters = (int) (insn >> 13 & 3);
    index = size == 2 ? (int) ((insn >> 11 & 1) << 1 | (insn >> 21 & 1)) : (int) (insn >> 11 & 1);
    if((size != 2 && size != 4) || (size == 2 && !q && index > 1) || (size == 4 && (!q || (insn >> 21 & 1)))) {
      return false;
    }
  } else {
    return false;
  }
  if(size == 1 || (size == 8 && !q)) {
    return false;
  }
  t_vector d = state->v[insn & 0x1f];
  t_vector n = state->v[insn >> 5 & 0x1f];
  t_vector m = state->v[insn >> 16 & 0x1f];
  t_vector result = {.d = {0, 0}};
  uint64_t sign = 1ULL << (size * 8 - 1);
  bool swapped = quarters & 1;
  for(int i = 0; i < (q ? 16 : 8) / size; i += 2) {
    int from = index < 0 ? i : 2 * index;
    uint64_t factor = get_element(&n, size, i + swapped);
    for(int part = 0; part < 2; part++) {
      bool negative = part ? quarters >= 2 : quarters == 1 || quarters == 2;
      uint64_t other = get_element(&m, size, from + (part ^ swapped)) ^ (negative ? sign : 0);
      uint64_t value = add ? add_complex(size, get_element(&n, size, i + part), NULL, other)
                           : add_complex(size, get_element(&d, size, i + part), &factor, other);
      memcpy(&result.b[(i + part) * size], &value, size);
    }
  }
  state->v[insn & 0x1f] = result;
  return true;
}

/*
 * FJCVTZS: a double to an integer as JavaScript has it, which takes the lower 32 bits. Z tells that nothing was lost.
 */
static void convert_javascript(uint32_t insn, t_optional_state *state) {
  uint64_t bits = state->v[insn >> 5 & 0x1f].d[0];
  int exponent = (int) (bits >> 52 & 0x7ff);
  uint64_t fraction = (bits & ((1ULL << 52) - 1)) | (exponent ? 1ULL << 52 : 0);
  bool negative = bits >> 63;
  bool flushed = exponent == 0 && fraction && (state->fpcr >> 24 & 1); // FZ: a denormal is zero
  if(flushed) {
    fraction = 0;
    raise(1u << 7); // IDC
  }
  int shift = (exponent ? exponent : 1) - 1075;
  uint64_t magnitude = 0;
  bool exact = true;
  bool in_range = exponent != 0x7ff;
  if(in_range) {
    if(shift >= 0) {
      magnitude = shift < 32 ? fraction << shift : 0;
      in_range = false; // at least 2^52
    } else {
      magnitude = shift > -64 ? fraction >> -shift : 0;
      exact = shift > -64 ? !(fraction & ((1ULL << -shift) - 1)) : !fraction;
      in_range = negative ? magnitude <= 0x80000000ULL : magnitude < 0x80000000ULL;
    }
  }
  if(!in_range) {
    raise(FPSR_IOC);
  } else if(!exact) {
    raise(1u << 4); // IXC
  }
  set_general(state, insn & 0x1f, (uint32_t) (negative ? -magnitude : magnitude));
  state->nzcv = in_range && exact && !flushed && !(negative && !magnitude) ? 1u << 30 : 0;
}

uint32_t optional_vectors(uint32_t insn) {
  uint32_t used = 1u << (insn & 0x1f) | 1u << (insn >> 5 & 0x1f) | 1u << (insn >> 16 & 0x1f);
  if((insn & 0x0f000000) == 0x0f000000) { // Rm has 4 bits where the fifth is one of the index of its element
    used |= 1u << (insn >> 16 & 0xf);
  }
  if((insn & 0xff000000) == 0x1f000000) {
    used |= 1u << (insn >> 10 & 0x1f);
  }
  return used;
}

bool optional_float(uint32_t insn, t_optional_state *state) {
  uint64_t fpcr = get_fpcr();
  uint32_t fpsr = get_fpsr();
  set_fpsr(state->fpsr);
  set_fpcr(state->fpcr & FPCR_MODES);
  bool done = true;
  if((insn & 0xfffffc00) == 0x1e7e0000) {
    convert_javascript(insn, state);
  } else if((insn & 0x7f000000) == 0x1e000000 || (insn & 0xff000000) == 0x1f000000) {
    done = run_scalar(insn, state);
  } else {
    done = (insn & 0x8e000000) == 0x0e000000 && (run_rounding_multiply(insn, state) || run_complex(insn, state) || run_vector(insn, state));
  }
  state->fpsr = get_fpsr();
  set_fpcr(fpcr);
  set_fpsr(fpsr);
  return done;
}
