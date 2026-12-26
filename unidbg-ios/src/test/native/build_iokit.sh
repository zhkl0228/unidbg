#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O1 -Wno-deprecated-declarations -Wno-unguarded-availability-new -framework CoreFoundation -framework IOKit \
  -dynamiclib -install_name @rpath/libiokit.dylib -o ../resources/example_binaries/libiokit.dylib iokit.c
