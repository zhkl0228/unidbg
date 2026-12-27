// What CFNetwork of iOS 7.1.2 does not know of newer systems, in its arm64 code.
// Each .org is an address of the library. What is there in this file goes over what is there in the library, see repair.sh.

Llibrary:

// The language of the header Accept-Language comes from a function of ../foundation/accept_language.m if that has put its address behind the
// variables of the library, at 0x1d6800. This is in what is left between the load commands and the code.
.set Lreplacement, 0x1d6800 - 0x1000
.org 0x1000
LcopyPreferredLanguageCode:
  adr x16, LcopyPreferredLanguageCode
  mov w17, #(Lreplacement & 0xffff)
  movk w17, #(Lreplacement >> 16), lsl #16
  ldr x16, [x16, x17]
  cbz x16, 1f
  br x16
1:
  stp x29, x30, [sp, #-16]! // that was in place of the branch
  b Llibrary + 0xa2e98

.org 0xa2e94 // _CFNetworkCopyPreferredLanguageCode
  b LcopyPreferredLanguageCode
