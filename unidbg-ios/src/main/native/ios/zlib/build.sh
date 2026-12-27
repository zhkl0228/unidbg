#!/usr/bin/env bash
# Builds the zlib of Apple, 1.2.12 like in the SDK, for 64-bit iOS out of its sources, see README.md.
# Usage: build.sh [folder for the sources], by default a new temporary one
set -e
cd "$(dirname "$0")"

TAG=zlib-100.120.1
LIBRARY="$PWD/../../../resources/ios/override/usr/lib/libz.1.dylib"
WORK="${1:-$(mktemp -d)}"

if [ ! -d "$WORK/zlib" ]; then
  git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$TAG" https://github.com/apple-oss-distributions/zlib "$WORK/zlib"
  echo '#include "../AddOn/zopt_defs.h"' >> "$WORK/zlib/zlib/zutil.h" # which what is published lacks
fi

cd "$WORK/zlib"
xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O2 -std=gnu11 -DNDEBUG -DUSE_MMAP -DVEC_OPTIMIZE -DINFFAST_OPT -Wno-deprecated-non-prototype \
  -Izlib -IAddOn -dynamiclib -Wl,-not_for_dyld_shared_cache -Wl,-dead_strip -exported_symbols_list libz.exp \
  -install_name /usr/lib/libz.1.dylib -compatibility_version 1 -current_version 1.2.12 -o "$LIBRARY" \
  zlib/{adler32,compress,crc32,deflate,gzclose,gzlib,gzread,gzwrite,infback,inffast,inflate,inftrees,trees,uncompr,zutil}.c \
  AddOn/zopt_inffast.c AddOn/ZAssembly/{adler32vec,crc32lt}_arm64.s
xcrun strip -x "$LIBRARY"
