// What is wrong in the arm64 code of libcommonCrypto.dylib of iOS 7.1.2, and right in newer systems.
// Each .org is an address of the library. What is there in this file goes over what is there in the library, see repair.sh.

Llibrary:

.set block_size, 8 // of a mode of corecrypto, behind the size of its context

.set kCCParamError, -4300
.set kCCAlignmentError, -4303
.set kCCDecodeError, -4304
.set kCCKeySizeError, -4310

.org 0x900 // there is nothing between the load commands and the code

// The end of data without padding, for both directions: anything that is left has to be refused.
// int no_pad(void *context, const void *functions, const void *mode, void *left, size_t size, void *out, size_t *moved)
Lno_pad:
  str xzr, [x6]
  cmp x4, #0
  csetm w0, ne
  ret

// The end of data with padding that is decrypted, which is one block. With a part of one the library has given what was in its memory.
.macro whole_block function
L\function\()_whole:
  cbz x4, Lno_pad // no data at all
  ldr x8, [x2, #block_size]
  cmp x4, x8
  b.ne Lno_pad
  stp x29, x30, [sp, #-0x10]! // which is what the branch has replaced
  b L\function + 4
.endm

whole_block ccpkcs7_decrypt_pad
whole_block ccpkcs7_decrypt_ecb_pad

// A key has to have a size that its algorithm knows. The library has encrypted without the key when it has another one.
// w25 is the algorithm, x19 the size, and x21 where the cryptor goes.
Lkey_size:
  mov x22, #0 // which is what the branch has replaced
  cmp w25, #6
  b.hi 1f // which the library refuses
  adr x8, Lkey_sizes
  add x8, x8, w25, uxtw #2
  ldrh w9, [x8]
  ldrh w10, [x8, #2]
  cmp x19, x9
  b.lo 2f
  cmp x19, x10
  b.hi 2f
  cbnz w25, 1f
  tst x19, #7 // the three sizes of AES
  b.eq 1f
2:
  mov w20, #kCCKeySizeError
  str xzr, [x21]
  b Llibrary + 0x34bc
1:
  b Llibrary + 0x3320
Lkey_sizes: // the smallest and the largest one of AES, DES, 3DES, CAST, RC4, RC2 and Blowfish
  .short 16, 32, 8, 8, 24, 24, 5, 16, 1, 512, 1, 128, 8, 56

// In CCKeyDerivationPBKDF x20 is the salt, and x21 its size
Lsalt:
  cbnz x20, 1f
  cbnz x21, Llibrary + 0x6be4
1:
  b Llibrary + 0x6bb0

// In CCSymmetricKeyWrap x28 is the size of the key to wrap, x19 the count of its 8 bytes, x21 what is freed at the end, and w24 the result.
Lwrap_size:
  tst x28, #7
  b.ne Lwrapped
  cmp x28, #16
  b.lo Lwrapped
  mov w24, #0
  mov x8, #0 // which is what the branch has replaced
  b Llibrary + 0x84dc
Lwrapped:
  ldr x8, [x29, #0x10] // where the size goes
  cbz x8, 1f
  add x9, x19, #1
  lsl x9, x9, #3
  cmp w24, #0
  csel x9, x9, xzr, eq
  str x9, [x8]
1:
  cbz x21, Llibrary + 0x8620
  b Llibrary + 0x8618

// In CCSymmetricKeyUnwrap x20 is the size of the wrapped key, x19 the count of the 8 bytes in the key, and the others as above with w26.
Lunwrap_size:
  mov x21, #0
  mov w26, #kCCParamError
  ldr x8, [x29, #0x10]
  cbz x8, Lunwrapped
  ldr x8, [x8]
  add x8, x8, #8
  cmp x8, x20
  b.lo Lunwrapped
  mov w26, #kCCDecodeError
  tst x20, #7
  b.ne Lunwrapped
  cmp x20, #24
  b.hs Llibrary + 0x86e0
Lunwrapped:
  ldr x8, [x29, #0x10]
  cbz x8, 1f
  lsl x9, x19, #3
  cmp w26, #0
  csel x9, x9, xzr, eq
  str x9, [x8]
1:
  cbz x21, Llibrary + 0x8844
  b Llibrary + 0x883c

// size_t unwrapped_size(CCWrappingAlgorithm algorithm, size_t size)
Lunwrapped_size:
  subs x0, x1, #8
  csel x0, xzr, x0, lo // which has been below 0
  ret

.org 0x331c // in CCCryptorCreateWithMode
  b Lkey_size

// Data without padding whose size is not that of whole blocks is refused with kCCAlignmentError. The library has left out the rest of it,
// and has reported success.

.org 0x3e04 // in CCCryptorFinal, which has not looked for a rest when it decrypts without padding
  nop
.org 0x3e40
  mov w9, #kCCAlignmentError
.org 0x3ec0
  mov w9, #kCCAlignmentError

// CCECCryptor takes a number to have as many bytes as its bits need, but they come in words of 8 bytes: 72 instead of 66 for P-521.
// Making or importing such a key has written behind its memory, and the public key of a pair was not copied to its end.
// In each of these x8 is the count of words afterwards. A public key has three numbers behind its first 16 bytes, a private one has four.

.org 0x5f00 // in ccMallocECCryptor
  add x8, x23, #63
  lsr x8, x8, #6
.org 0x5f1c
  lsl x8, x8, #5
.org 0x5f34
  mov x9, #24

.org 0x5fc0 // in CCECCryptorGetPublicKeyFromPrivateKey
  add x8, x0, #63
  lsr x8, x8, #6
  mov x9, #24

.org 0x6124 // in ccECCryptorFree, which clears the memory
  add x8, x0, #63
  lsr x8, x8, #6
.org 0x615c
  lsl x8, x8, #5
.org 0x616c
  mov x9, #24

.org 0x694c // in CCHmacInit, which has done nothing for a key that is NULL, which an empty one may be
  nop

// CCKeyDerivationPBKDF has given -1 for arguments that it refuses, and has refused a salt that is NULL and has no bytes.
.org 0x6b44
  mov w0, #kCCParamError
.org 0x6b54
  mov w0, #kCCParamError
.org 0x6ba4
  mov w0, #kCCParamError
.org 0x6bac
  b Lsalt

// CCSymmetricKeyWrap has left out what does not fill 8 bytes, and CCSymmetricKeyUnwrap has written behind a buffer that is too small.
// Both have given -1 for all errors, and have not told the size.
.org 0x84b4
  mov w24, #kCCParamError
.org 0x84cc
  mov w24, #kCCParamError
.org 0x84d8
  b Lwrap_size
.org 0x8514
  ldr x8, [x26] // the initial value as it is, and not from its end to its beginning
  b Llibrary + 0x8528
.org 0x8614
  b Lwrapped
.org 0x86dc
  b Lunwrap_size
.org 0x86fc
  mov w26, #kCCParamError
.org 0x87e0
  ldr x8, [x11] // the initial value
  b Llibrary + 0x87f4
.org 0x87f8
  mov w26, #kCCDecodeError
.org 0x8838
  b Lunwrapped
.org 0x888c // CCSymmetricUnwrappedSize
  b Lunwrapped_size

.org 0x8db8
Lccpkcs7_decrypt_pad:
  b Lccpkcs7_decrypt_pad_whole

.org 0x8f0c
Lccpkcs7_decrypt_ecb_pad:
  b Lccpkcs7_decrypt_ecb_pad_whole

.org 0x91c8 // ccnopad_encrypt_pad
  b Lno_pad
.org 0x91d4 // ccnopad_decrypt_pad
  b Lno_pad
