#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk "${SDK:-iphoneos}" clang -target "${TARGET:-arm64-apple-ios12.0}" -O1 -Wno-unused-function -dynamiclib \
  -install_name @rpath/libsysctls.dylib -o ../resources/example_binaries/libsysctls.dylib sysctls.c
