#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk "${SDK:-iphoneos}" clang -target "${TARGET:-arm64-apple-ios17.4}" -O1 -fblocks -Wno-unused-function -Wno-deprecated-declarations -Wno-unguarded-availability-new -lobjc -lz \
  -framework CoreFoundation -framework CFNetwork -dynamiclib -install_name @rpath/libnewer_functions.dylib -o ../resources/example_binaries/libnewer_functions.dylib newer_functions.c
