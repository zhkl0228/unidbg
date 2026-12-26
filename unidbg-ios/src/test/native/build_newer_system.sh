#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk "${SDK:-iphoneos}" clang -target "${TARGET:-arm64-apple-ios14.0}" -O1 -fblocks -Wno-unused-function -Wno-deprecated-declarations -lobjc -dynamiclib \
  -install_name @rpath/libnewer_system.dylib -o ../resources/example_binaries/libnewer_system.dylib newer_system.c
