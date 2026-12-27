// Lets SecureTransport of iOS 7.1.2 have the extensions of TLS that newer systems know, in the arm64 code of Security.
// Each .org is an address of the library. What is there in this file goes over what is there in the library, see repair.sh.

Llibrary:

// ../foundation/secure_transport.m puts the addresses of two functions behind the variables of the library. The first gets a
// message of the handshake that was made and is not in the digest of them yet, the second one that was read. It keeps what it
// knows of a context in an object, for which there is a pointer more at the end of the context.
.set Lfunctions, 0x67000 - 0x1000
.set LsizeOfContext, 0x510 + 0x10
.set Lobject, 0x520

// This is in what is left between the load commands and the code.
.org 0x1000
LfindFunctions:
  adr x16, LfindFunctions
  mov w17, #(Lfunctions & 0xffff)
  movk w17, #(Lfunctions >> 16), lsl #16
  add x16, x16, x17
  ret

LmakeMessage: // x0 and x20 are the record, x8 makes the message, x19 is the context
  stp x29, x30, [sp, #-16]!
  mov x29, sp
  blr x8
  cbnz w0, 1f
  bl LfindFunctions
  ldr x8, [x16]
  cbz x8, 1f
  mov x0, x20
  mov x1, x19
  blr x8
1:
  ldp x29, x30, [sp], #16
  ret

LprocessMessage: // x0 is the message, x1 the context
  stp x29, x30, [sp, #-32]!
  mov x29, sp
  stp x0, x1, [sp, #16]
  bl 2f
  cbnz w0, 1f
  bl LfindFunctions
  ldr x8, [x16, #8]
  cbz x8, 1f
  ldp x0, x1, [sp, #16]
  blr x8
1:
  ldp x29, x30, [sp], #32
  ret
2:
  stp x29, x30, [sp, #-16]! // that was in place of the branch
  b Llibrary + 0x18880

LreleaseObject: // x19 is the context
  stp x29, x30, [sp, #-16]!
  mov x29, sp
  ldr x0, [x19, #Lobject]
  cbz x0, 1f
  bl Llibrary + 0x4eb2c // CFRelease
1:
  add x0, x19, #0x10 // that was in place of the branch
  ldp x29, x30, [sp], #16
  ret

.org 0x166ac // SSLCreateContextWithRecordFuncs, the size for _CFRuntimeCreateInstance
  mov x2, #LsizeOfContext
.org 0x166cc // and that for bzero
  mov x1, #LsizeOfContext

.org 0x184f4 // SSLContextDestroy
  bl LreleaseObject

.org 0x1887c // SSLProcessHandshakeMessage
  b LprocessMessage

.org 0x19b78 // SSLPrepareAndQueueMessage
  bl LmakeMessage
