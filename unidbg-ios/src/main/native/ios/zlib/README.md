# zlib

`resources/ios/override/usr/lib/libz.1.dylib` goes over the one of iOS 7.1.2 for 64-bit programs. `build.sh` builds it on a
Mac with Xcode, out of what Apple publishes:

| | |
| --- | --- |
| Source | <https://github.com/apple-oss-distributions/zlib>, tag `zlib-100.120.1`, commit `3dbd11404a18ac1d6ed3ca9c1d6a01d049bf8674` |
| License | That of zlib, and the Apache License 2.0 for what Apple added in `AddOn` |
| Version | 1.2.12, which is what the header of the SDK and macOS have too |
| Change | `zlib/zutil.h` includes `AddOn/zopt_defs.h`, which it needs with the options that Apple builds with, and which is missing in what is published. The script adds the line to its own copy |

## Why

iOS 7.1.2 has 1.2.5.

- Programs for newer systems call functions that it does not have: `uncompress2`, `inflateValidate`, `inflateGetDictionary`,
  `deflateGetDictionary`, `crc32_z`, `gzfread`, `gzfwrite`, `gzgetc_` and others.
- `gzgetc` is a macro of the header, which reads the state of the file directly. 1.2.5 has another layout, so a program that
  is compiled with a newer SDK reads something wrong from it.

The library exports everything that the one of iOS 7.1.2 does. `NewerFunctionsTest` checks it, with what macOS gives for the
same data.
