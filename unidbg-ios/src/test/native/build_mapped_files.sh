#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk "${SDK:-iphoneos}" clang -target "${TARGET:-arm64-apple-ios17.4}" -O1 -Wno-unused-function -Wno-deprecated-declarations \
  -dynamiclib -install_name @rpath/libmapped_files.dylib -o ../resources/example_binaries/libmapped_files.dylib mapped_files.c
