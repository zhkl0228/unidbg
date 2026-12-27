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

// A number for a format with a locale was signed, so that %u of 4294967295 was "-1". macOS takes the sign for the upper half of a number of 64
// bits. x8 is the argument here, x3 its value, x26 the number of the argument in the specifier and x27 the formatter.
Lunsigned:
  ldrb w9, [x26, #4]
  cmp w9, #4 // CFFormatStyleUnsigned
  b.ne Llibrary + 0xd9d6c
  ldrh w9, [x8, #2]
  ldr x10, [x3]
  cmp w9, #4 // CFFormatSize8
  b.eq 1f
  mov w10, w10
  cmp w9, #1
  b.ne 2f
  and x10, x10, #0xff
2:
  cmp w9, #2
  b.ne 1f
  and x10, x10, #0xffff
1:
  sub sp, sp, #32
  stp xzr, x10, [sp] // the upper half of 128 bits is the first
  tbnz x10, #63, 3f
  mov x1, x27
  add x3, sp, #8
  bl Llibrary + 0x68230 // CFNumberFormatterCreateStringWithValue
  b 4f
3:
  mov x1, #17 // kCFNumberSInt128Type
  mov x2, sp
  bl Llibrary + 0x5ff4 // CFNumberCreate
  str x0, [sp]
  mov x2, x0
  mov x1, x27
  mov x0, #0
  bl Llibrary + 0x67e40 // CFNumberFormatterCreateStringWithNumber
  str x0, [sp, #8]
  ldr x0, [sp]
  bl Llibrary + 0x5900 // CFRelease
  ldr x0, [sp, #8]
4:
  add sp, sp, #32
  b Llibrary + 0xd9d74
// A formatter took a number from 2^63 on, which has 128 bits, for a negative one of 64 bits. It takes the text of the number now, as it does for
// a number of another class.
Lformatted:
  mov x0, x21
  bl Llibrary + 0x11d30 // _CFNumberGetType2
  cmp x0, #17
  b.eq Llibrary + 0x67f38
  mov x22, x0
  b Llibrary + 0x67f0c
// CFNumberGetType hides the type of 128 bits. This does so for the number of another class, like NSConstantIntegerNumber.
Ltype:
  mov x0, x19
  bl Llibrary + 0x150a0c // objc_msgSend
  cmp x0, #17
  mov w8, #4 // kCFNumberSInt64Type
  csel x0, x8, x0, eq
  b Llibrary + 0x68208
// A negative number became one of 128 bits by way of its distance to -2^64, which has not enough digits: -70000.0 was not equal to -70000 for
// CFNumberCompare. d1 is the number and x8 where to go on, with the result in x16, the upper half, and x17.
Lconvert:
  fabs d2, d1
  mov x16, #0x3bf0000000000000 // 2^-64
  fmov d3, x16
  fmul d2, d2, d3
  fcvtzu x16, d2
  ucvtf d3, x16
  fsub d2, d2, d3
  fcvtzu x17, d2, #64
  fcmp d1, #0.0
  b.pl 1f
  negs x17, x17
  ngc x16, x16
1:
  br x8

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

.org 0x2d91c // -[__NSCFNumber boolValue] looked at 32 bits only
  add x2, sp, #8
  mov x1, #4 // kCFNumberSInt64Type
.org 0x2d92c
  ldr x8, [sp, #8]
  cmp x8, #0

.org 0x339f4 // __parseComponents
  b LparametersOfASCII
.org 0x33d2c
  b LparametersOfUnicode
.org 0x51ec8 // __CFBundleTryOnePreferredLprojNameInURL
  b LinURL
.org 0x57820 // __CFBundleTryOnePreferredLprojNameInArray
  b LinArray
.org 0x67f04 // CFNumberFormatterCreateStringWithNumber
  b Lformatted
.org 0x68220 // CFNumberGetType
  b Ltype
.macro CONVERT address, number, upper, lower // in place of nine instructions
.org \address
  fmov d1, \number
  adr x8, 1f
  b Lconvert
1:
  mov \upper, x16
  mov \lower, x17
  b Llibrary + \address + 36
.endm
CONVERT 0xbff5c, d0, x8, x9 // __CFNumberGetValue
CONVERT 0xc00c8, d0, x8, x9
CONVERT 0xc08c0, d0, x8, x9 // __CFNumberGetValueCompat
CONVERT 0xc09f8, d1, x8, x9
CONVERT 0xc0b14, d0, x11, x12
CONVERT 0xc0bb8, d0, x11, x12
.org 0xd9d10 // __CFStringAppendFormatCore
  b Lunsigned
