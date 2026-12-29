#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk "${SDK:-iphoneos}" clang -target "${TARGET:-arm64-apple-ios12.0}" -O1 -Wno-unused-function -Wno-deprecated-non-prototype \
  -dynamiclib -install_name @rpath/libprocesses.dylib -o ../resources/example_binaries/libprocesses.dylib processes.c
