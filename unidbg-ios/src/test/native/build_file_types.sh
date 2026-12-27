#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk "${SDK:-iphoneos}" clang -target "${TARGET:-arm64-apple-ios14.0}" -O1 -Wno-unused-function -Wno-unguarded-availability-new -Wno-deprecated-declarations -fobjc-arc \
  -framework Foundation -framework CoreServices -framework UniformTypeIdentifiers -dynamiclib \
  -install_name @rpath/libfile_types.dylib -o ../resources/example_binaries/libfile_types.dylib file_types.m
