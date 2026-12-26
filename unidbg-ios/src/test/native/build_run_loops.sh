#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O1 -fblocks -framework CoreFoundation -dynamiclib -install_name @rpath/librun_loops.dylib \
  -o ../resources/example_binaries/librun_loops.dylib run_loops.c
