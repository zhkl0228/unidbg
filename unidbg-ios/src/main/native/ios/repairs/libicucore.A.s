// What is wrong in the arm64 code of ICU 51 of iOS 7.1.2. Each .org is an address of the library. What is there in this file goes over what is
// there in the library, see repair.sh. The sources are https://github.com/unicode-org/icu/tree/release-51-2/icu4c/source/i18n.

Llibrary:

// This is in what is left between the load commands and the code.
.org 0x700
// DecimalFormat::subformat: a zero has no digit that counts, so that one more came after it for the least number of significant digits: "%g" with
// a locale gave "0.0" for 0. It counts since ICU 52. w21 is the number of digits so far, x22 the list of digits.
Lzero:
  cbnz w21, 1f
  mov x0, x22
  bl Llibrary + 0xd3bd8 // DigitList::getCount
  cmp w0, #0
  cinc w21, w21, eq
1:
  ldr w8, [sp, #0x34] // that was in place of the branch
  b Llibrary + 0xced0c
// DigitList::round: -0 became 0, as decNumberPlus is 0 + x. x0 and x1 are the number, x2 the context.
Lround:
  stp x29, x30, [sp, #-32]!
  mov x29, sp
  ldrb w8, [x0, #8]
  str x8, [sp, #16]
  bl Llibrary + 0xc5d50 // uprv_decNumberPlus
  ldr x8, [sp, #16]
  ldrb w9, [x0, #8]
  and w8, w8, #0x80 // DECNEG
  orr w9, w9, w8
  strb w9, [x0, #8]
  ldp x29, x30, [sp], #32
  ret
// NFSubstitution::doSubstitution(double): a number that does not fit into 64 bits goes on as a double. d8 is the number.
Lsubstitution:
  fabs d0, d8
  mov x8, #0x43e0000000000000 // 2^63
  fmov d1, x8
  fcmp d0, d1
  b.ge Llibrary + 0xf6678
  b Llibrary + 0xf6650

// uprv_maxMantissa: 2^54 was the largest number to be spelled out, any other from there on came out as eighteen quadrillion.
.org 0x38208
  mov x8, #0x43e0000000000000 // 2^63
  fmov d0, x8
  ret
.org 0xced08
  b Lzero
.org 0xd3fd0
  bl Lround
.org 0xf6644
  b Lsubstitution
