// What is wrong in the arm64 code of libcorecrypto.dylib of iOS 7.1.2, and right in newer systems.
// Each .org is an address of the library. What is there in this file goes over what is there in the library, see repair.sh.

Llibrary:

.set key, 16 // of a key: its curve, which is the prime p with other functions, and then at 16 the numbers x, y, 1, and for a private key k
.set curve, 16 // of a curve: the count of words in a number, a function, and then at 16 the numbers p, b, and the point to begin with

.org 0x2000 // there is nothing between the load commands and the code

// ECDSA takes as many bits of a digest as the curve has. The library fails when there are more, or takes too many for P-224.
// int read_digest(size_t words, uint64_t *number, size_t size, const void *digest), and the prime of the curve in x8
Lread_digest_to_verify:
  mov x8, x22
  b Lread_digest
Lread_digest_to_sign:
  mov x8, x26
Lread_digest:
  add x8, x8, x0, lsl #3
  ldur x8, [x8, #-8]
  clz x8, x8
  lsl x9, x0, #3
  sub x8, x9, x8, lsr #3 // the bytes of the prime, which are those of the order as well
  cmp x2, x8
  csel x2, x2, x8, lo
  b Lccn_read_uint

// A public key has to be a point of its curve, or else the shared secrets tell something about the private key.
// int check_point(const uint64_t *key): 0 when x and y are below p, and y * y = x * x * x - 3 * x + b
Lcheck_point:
  stp x29, x30, [sp, #-0x30]!
  mov x29, sp
  stp x19, x20, [sp, #0x10]
  stp x21, x22, [sp, #0x20]
  sub sp, sp, #0xa0 // two numbers of up to 9 words, the first of which is that at sp
  ldr x19, [x0]
  ldr x22, [x19]
  add x20, x0, #key // x
  add x21, x20, x22, lsl #3 // y
  mov x0, x22
  mov x1, x20
  add x2, x19, #curve
  bl Lccn_cmp
  tbz w0, #31, 1f
  mov x0, x22
  mov x1, x21
  add x2, x19, #curve
  bl Lccn_cmp
  tbz w0, #31, 1f
  mov x0, x19
  mov x1, sp
  mov x2, x20
  bl Lcczp_sqr
  mov x0, x19
  mov x1, sp
  mov x2, sp
  mov x3, x20
  bl Lcczp_mul
.rept 3
  mov x0, x19
  mov x1, sp
  mov x2, sp
  mov x3, x20
  bl Lcczp_sub
.endr
  mov x0, x19
  mov x1, sp
  mov x2, sp
  add x3, x19, #curve
  add x3, x3, x22, lsl #3 // b
  bl Lcczp_add
  mov x0, x19
  add x1, sp, #0x50
  mov x2, x21
  bl Lcczp_sqr
  mov x0, x22
  mov x1, sp
  add x2, sp, #0x50
  bl Lccn_cmp
  cbz w0, 2f
1:
  mov w0, #-1
2:
  mov sp, x29
  ldp x21, x22, [sp, #0x20]
  ldp x19, x20, [sp, #0x10]
  ldp x29, x30, [sp], #0x30
  ret

// The function itself, and then the check of the key that it has made. The key is the argument in that register.
// There is no curve in x0 when no curve has a key of that size, which the library has not noticed.
.macro checked function, register
L\function\()_checked:
  cbz x0, 3f
  stp x29, x30, [sp, #-0x20]!
  mov x29, sp
  str \register, [sp, #0x10]
  bl 1f
  ldr x1, [sp, #0x10]
  ldp x29, x30, [sp], #0x20
  cbnz w0, 2f
  mov x0, x1
  b Lcheck_point
1:
  stp x29, x30, [sp, #-0x10]! // which is what the branch has replaced
  b L\function + 4
3:
  mov w0, #-1
2:
  ret
.endm

checked ccec_import_pub, x3
checked ccec_make_priv, x7
checked ccec_make_pub, x5
checked ccec_x963_import_priv, x3
checked ccec_x963_import_pub, x3

// A context of GCM goes from its IV to the data that is authenticated only, and then to the text. A program that leaves one of them out
// has got neither a text nor a tag, and no error.
Lgcm_begin_text: // with the context in x22, and where to go on in x23, which the functions do not use yet
  mov x0, x22
  mov x1, #0
  mov x2, #0
  bl Lccmode_gcm_gmac
  br x23

Lgcm_begin_encrypt:
  adr x23, Lgcm_encrypt_begins
  b Lgcm_begin_text

Lgcm_begin_decrypt:
  adr x23, Lgcm_decrypt_begins
  b Lgcm_begin_text

Lgcm_finish_without_text:
  mov x0, x22
  mov x1, #0
  mov x2, #0
  mov x3, #0
  bl Lccmode_gcm_encrypt
  b Lgcm_finishes

.org 0x11dc4
Lccec_import_pub:
  b Lccec_import_pub_checked

.org 0x11ea4
Lccec_make_priv:
  b Lccec_make_priv_checked

.org 0x11f94
Lccec_make_pub:
  b Lccec_make_pub_checked

.org 0x12528 // in ccec_sign
  bl Lread_digest_to_sign

.org 0x131b4 // in ccec_verify
  bl Lread_digest_to_verify

.org 0x137b8
Lccec_x963_import_priv:
  b Lccec_x963_import_priv_checked

.org 0x13950
Lccec_x963_import_pub:
  b Lccec_x963_import_pub_checked

.org 0x15a08 // in ccmode_gcm_decrypt
  b.ne Lgcm_begin_decrypt
Lgcm_decrypt_begins:

.org 0x15c4c
Lccmode_gcm_encrypt:

.org 0x15c8c
  b.ne Lgcm_begin_encrypt
Lgcm_encrypt_begins:

.org 0x15ef0 // in ccmode_gcm_finalize
  b.ne Lgcm_finish_without_text
Lgcm_finishes:

.org 0x163b0
Lccmode_gcm_gmac:

.org 0x16ef8
Lccn_cmp:

.org 0x17814
Lccn_read_uint:

// The last block has been left out when it does not end with a padding, without a word of it. Newer systems give the whole block.
.org 0x18ae4 // in ccpad_pkcs7_decrypt
  csel x8, xzr, x8, ne

// OAEP needs room for two digests and two bytes. In a smaller key the library has seen room without end, and has encrypted something that
// nobody can decrypt.
.org 0x20880 // in ccrsa_oaep_encode_parameter
  b.lt Llibrary + 0x20a34

.org 0x290c8
Lcczp_add:

.org 0x29fc4
Lcczp_mul:

.org 0x2a8d0
Lcczp_sqr:

.org 0x2a8d8
Lcczp_sub:

.org 0x2b02c // in ccpad_pkcs7_ecb_decrypt, as above
  csel x8, xzr, x8, ne

// ccder_decode_rsa_priv has put the last three numbers of a private RSA key 16 bytes behind the place where everything else has them,
// so that a key of CCRSACryptorImport has decrypted and signed wrong.

.org 0x2b864
  add x1, x8, #0x10 // d mod (p - 1)

.org 0x2b898
  add x1, x8, #0x20 // d mod (q - 1)

.org 0x2b8b4
  add x1, x8, #0x20 // q^-1 mod p
