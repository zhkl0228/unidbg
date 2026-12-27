// What is wrong in the arm64 code of CoreFoundation of iOS 7.1.2, and what it does not know of newer systems.
// Each .org is an address of the library. What is there in this file goes over what is there in the library, see repair.sh.

Llibrary:

// Since iOS 9 a preferred language has a region: "zh-Hans-CN" after "zh-Hans". A bundle takes the localization for the language and the script
// then. This is in what is left between the load commands and the code, for the two functions that try one language with an array of names.
.org 0x1000
LinArray:
  adr x16, 1f
  b Ltry
1:
  stp x29, x30, [sp, #-16]! // that was in place of the branch
  b Llibrary + 0x57824
LinURL:
  adr x16, 1f
  b Ltry
1:
  stp x29, x30, [sp, #-16]!
  b Llibrary + 0x51ecc
Ltry: // names, language, chosen, flag
  stp x29, x30, [sp, #-64]!
  mov x29, sp
  stp x19, x20, [sp, #16]
  stp x21, x22, [sp, #32]
  str x23, [sp, #48]
  mov x19, x0
  mov x20, x1
  mov x21, x2
  mov x22, x3
  mov x23, x16
  blr x23
  cbnz w0, 2f
  mov x0, x20
  bl Llibrary + 0xb210 // CFStringGetLength
  cmp x0, #10
  mov w0, #0
  b.ne 2f
  mov x0, x20
  mov x1, #7
  bl Llibrary + 0x30d10 // CFStringGetCharacterAtIndex
  cmp w0, #'-'
  mov w0, #0
  b.ne 2f
  mov x1, x20
  mov x2, #0
  mov x3, #7
  bl Llibrary + 0x2a70c // CFStringCreateWithSubstring
  mov x20, x0
  mov x0, x19
  mov x1, x20
  mov x2, x21
  mov x3, x22
  blr x23
  mov w19, w0
  mov x0, x20
  bl Llibrary + 0x5900 // CFRelease
  mov w0, w19
2:
  ldr x23, [sp, #48]
  ldp x21, x22, [sp, #32]
  ldp x19, x20, [sp, #16]
  ldp x29, x30, [sp], #64
  ret

// Since iOS 13 what comes after a semicolon belongs to the path of a URL, before it was a parameter. ../foundation/core_foundation.m sets the
// byte at 0x1db800, behind the numbers below, for that. These are in place of the start of the two loops that look for the semicolon.
.set LnoParameters, 0x1db800 - 0x1000
LparametersOfASCII: // x21 becomes the position, x22 is the end of the path and x25 its start
  adr x11, Llibrary + 0x1000
  mov w21, #(LnoParameters & 0xffff)
  movk w21, #(LnoParameters >> 16), lsl #16
  ldrb w11, [x11, x21]
  mov x21, x22
  cbnz w11, Llibrary + 0x33a24
  mov x21, x25
  b Llibrary + 0x339f8
LparametersOfUnicode: // the same with x27
  adr x11, Llibrary + 0x1000
  mov w27, #(LnoParameters & 0xffff)
  movk w27, #(LnoParameters >> 16), lsl #16
  ldrb w11, [x11, x27]
  mov x27, x22
  cbnz w11, Llibrary + 0x33d5c
  mov x27, x25
  b Llibrary + 0x33d30

// An integer from -1 to 12 was one object for all types, which said that it is an int, as the runtime here has no tagged pointers. A tagged pointer has the type, so that [@1LL objCType] is "q". Here
// there is one object for each type: the pointers to them are in what is left of the last page of __DATA, 0x1810 behind the variables of CFNumber.
.org 0x62dc // in CFNumberCreate, with the value in x8, the flags of the type in x21 and the variables in x22
  b Lcached
.org 0x6378 // x20 is a new number that was not there yet
  mov x0, #0
  mov x1, x20
  add x2, x24, #0x810
  bl Llibrary + 0x150b74 // OSAtomicCompareAndSwapPtrBarrier
  cbz w0, Llibrary + 0x6450
  mov x0, x20
  bl Llibrary + 0x3130 // CFRetain
  b Llibrary + 0x6450
Lcached:
  and w9, w21, #3 // different for 8, 16, 32 and 64 bits
  add x24, x22, x9, lsl #7
  add x24, x24, x8, lsl #3
  add x24, x24, #1, lsl #12
  ldr x0, [x24, #0x810]
  cbz x0, Llibrary + 0x62f0
  bl Llibrary + 0x3130 // CFRetain
  b Llibrary + 0x6454

.org 0x339f4 // __parseComponents
  b LparametersOfASCII
.org 0x33d2c
  b LparametersOfUnicode
.org 0x51ec8 // __CFBundleTryOnePreferredLprojNameInURL
  b LinURL
.org 0x57820 // __CFBundleTryOnePreferredLprojNameInArray
  b LinArray
