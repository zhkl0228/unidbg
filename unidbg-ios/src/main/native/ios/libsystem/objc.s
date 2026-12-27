; What the runtime of iOS 16 has over that of iOS 15.4: a function for each register that an object may be in

.macro JUMP function
  adrp x16, \function@GOTPAGE
  ldr x16, [x16, \function@GOTPAGEOFF]
  br x16
.endmacro

.macro FUNCTIONS register
  .globl _objc_retain_x\register, _objc_release_x\register
  .p2align 2
_objc_retain_x\register:
  mov x0, x\register
  JUMP _objc_retain
_objc_release_x\register:
  mov x0, x\register
  JUMP _objc_release
.endmacro

.irp register, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28
  FUNCTIONS \register
.endr

.globl _objc_claimAutoreleasedReturnValue
_objc_claimAutoreleasedReturnValue:
  JUMP _objc_retainAutoreleasedReturnValue

.subsections_via_symbols
