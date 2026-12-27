// What is wrong in the arm64 code of libcompiler_rt of iOS 7.1.2. Each .org is an address of the library. What is there in this file goes over what
// is there in the library, see repair.sh.

// A number of 2^116 or more, or a float of 2^87 or more, became one of 128 bits with a wrong lower half, the same as the upper half: the shift by 64
// or more left it as the processor makes it, with the lower six bits of the distance. The room for one more instruction is that of an orr with 0.

.org 0x3104 // __fixdfti, x10 is to be shifted by x11 and x14 is what goes over into the upper half for less than 64
  sub x15, x11, #64
  lsl x16, x10, x15
  lsl x10, x10, x11
  cmp x15, #0
  csel x14, x16, x14, ge
  csel x10, xzr, x10, ge
.org 0x31b0 // __fixsfti, the same with x11, x12 and x15
  sub x16, x12, #64
  lsl x17, x11, x16
  lsl x11, x11, x12
  cmp x16, #0
  csel x15, x17, x15, ge
  csel x11, xzr, x11, ge
.org 0x3238 // __fixunsdfti, the same with x8, x9 and x10, and the result in x0 and x1
  lsr x10, x8, x11
  sub x11, x9, #64
  lsl x12, x8, x11
  lsl x0, x8, x9
  cmp x11, #0
  csel x1, x12, x10, ge
  csel x0, xzr, x0, ge
