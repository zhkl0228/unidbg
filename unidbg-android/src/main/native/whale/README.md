# libwhale.so

`src/main/resources/android/lib/*/libwhale.so` is [whale](https://github.com/asLody/whale), built with the NDK r19.

One instruction of the library for `arm64-v8a` is changed. Whale moves the first instructions of a function that it hooks,
and took the immediate of `ADR` and `ADRP` for one of 12 bits instead of 21, so an `ADR` of an address more than 2 KB away
gave another one. `free` in the `libc.so` of Android 16 begins with such an `ADR`. At `0x60668` is `mov w0, #21` in place of
`mov w0, #12`, which is this change of the source:

```diff
--- a/whale/src/dbi/arm64/instruction_rewriter_arm64.cc
+++ b/whale/src/dbi/arm64/instruction_rewriter_arm64.cc
@@ -53,7 +53,7 @@
     u4 immlo = (insn >> 29) & 0x3;
     u4 immhi = (insn >> 5) & 0x7ffff;
     auto rd = XReg((insn >> 0) & 0x1f);
-    u8 imm = SignExtend64(12, (immhi << 2) | immlo);
+    u8 imm = SignExtend64(21, (immhi << 2) | immlo);
     u8 pcrel_address;
     if (op == 0) {  // adr
         pcrel_address = (uint64_t) pc;
```
