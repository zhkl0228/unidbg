#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O1 -Wno-deprecated-declarations -dynamiclib -install_name @rpath/libmemory_regions.dylib \
  -o ../resources/example_binaries/libmemory_regions.dylib memory_regions.c
