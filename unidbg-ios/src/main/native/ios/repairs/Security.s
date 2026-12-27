// Lets SecureTransport of iOS 7.1.2 have the extensions and the suites of TLS that newer systems know, in the arm64 code of
// Security.
// Each .org is an address of the library. What is there in this file goes over what is there in the library, see repair.sh.

Llibrary:

// ../foundation/secure_transport.m puts the addresses of two functions behind the variables of the library. The first gets a
// message of the handshake that was made and is not in the digest of them yet, the second one that was read. It keeps what it
// knows of a context in an object, for which there is a pointer more at the end of the context. After them tls_records.c has
// one that writes the suites of a client, and one that tells whether a suite can be taken. It also encrypts with AES-GCM.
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

LofferSuites: // x20 is the context, x1 where they go to or 0, and the result how many bytes they have
  stp x29, x30, [sp, #-16]!
  mov x29, sp
  bl LfindFunctions
  ldr x8, [x16, #16]
  mov x0, x20
  blr x8
  ldp x29, x30, [sp], #16
  ret

LcountSuites: // w8 is the result
  stp x29, x30, [sp, #-16]!
  mov x29, sp
  mov x1, #0
  bl LofferSuites
  lsr w8, w0, #1
  ldp x29, x30, [sp], #16
  ret

LwriteSuites: // x0 is where they go to, and then what is behind them
  stp x29, x30, [sp, #-32]!
  mov x29, sp
  str x0, [sp, #16]
  mov x1, x0
  bl LofferSuites
  ldr x8, [sp, #16]
  add x0, x8, x0
  ldp x29, x30, [sp], #32
  ret

LchooseSuite: // x19 is the context, w0 the suite and the result: 0xffff when it cannot be taken
  stp x29, x30, [sp, #-16]!
  mov x29, sp
  mov w1, w0
  bl LfindFunctions
  ldr x8, [x16, #24]
  mov x0, x19
  blr x8
  ldp x29, x30, [sp], #16
  ret

LtakeSuite: // x19 is the context, w11 the suite
  mov w0, w11
  bl LchooseSuite // the caller has saved x30
  mov w8, #0xffff
  cmp w0, w8
  b.eq Llibrary + 0x2037c // errSSLNegotiation
  mov x0, x19 // that was in place of the branch
  b Llibrary + 0x20368

// The list of iOS 7.1.2 with those that its source has for AES-GCM: they are the first of their kind.
.p2align 2
LcipherSuites:
  .hword 0xc02c, 0xc02b, 0xc024, 0xc023, 0xc00a, 0xc009, 0xc007, 0xc008 // ECDHE_ECDSA
  .hword 0xc030, 0xc02f, 0xc028, 0xc027, 0xc014, 0xc013, 0xc011, 0xc012 // ECDHE_RSA
  .hword 0xc02e, 0xc02d, 0xc026, 0xc025, 0xc032, 0xc031, 0xc02a, 0xc029 // ECDH_ECDSA, ECDH_RSA
  .hword 0xc005, 0xc004, 0xc002, 0xc003, 0xc00f, 0xc00e, 0xc00c, 0xc00d
  .hword 0x009d, 0x009c, 0x003d, 0x003c, 0x002f, 0x0005, 0x0004, 0x0035, 0x000a // RSA
  .hword 0x009f, 0x009e, 0x0067, 0x006b, 0x0033, 0x0039, 0x0016 // DHE_RSA
  .hword 0x00a7, 0x00a6, 0x006c, 0x006d, 0x0034, 0x003a, 0x0018, 0x001b // DH_anon
  .hword 0xc006, 0xc010, 0xc001, 0xc00b // without encryption
  .hword 0x00af, 0x00ae, 0x008d, 0x008c, 0x008a, 0x008b, 0x00b1, 0x00b0, 0x002c // PSK
  .hword 0x003b, 0x0002, 0x0001
.set Lcount, 58 + 14

.macro list register // was an adrp and an add
  adr \register, LcipherSuites
  nop
.endm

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

.org 0x1a4cc // SSLEncodeClientHello
  bl LcountSuites
.org 0x1a770
  bl LwriteSuites
  b Llibrary + 0x1a7a4

.org 0x1ad50 // SSLProcessClientHello, for each suite that both sides have
  bl LchooseSuite
  cmp w0, w27

.org 0x1fe7c // sslBuildCipherSuiteArray
  mov x8, #Lcount
.org 0x1fe84
  mov x0, #(Lcount * 2)
.org 0x1fef8
  list x8
.org 0x1ff0c
  list x8
.org 0x20004
  cmp w27, #Lcount

.org 0x200b4 // SSLGetNumberSupportedCiphers
  mov x8, #Lcount

.org 0x200ec // SSLGetSupportedCiphers
  cmp x8, #Lcount
.org 0x200f4
  list x8
  mov x2, #(Lcount * 2)
.org 0x20110
  mov x8, #Lcount

.org 0x2017c // SSLSetEnabledCiphers
  list x9
.org 0x20190
  cmp w12, #(Lcount - 1)

.org 0x20214 // SSLGetNumberEnabledCiphers
  mov x9, #Lcount

.org 0x20294 // SSLGetEnabledCiphers
  cmp x9, #Lcount
.org 0x2029c
  list x1
  mov x2, #(Lcount * 2)
.org 0x202b4
  mov x8, #Lcount

.org 0x20364 // FindCipherSpec
  b LtakeSuite
