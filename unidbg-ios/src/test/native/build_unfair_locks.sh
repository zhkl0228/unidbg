#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk "${SDK:-iphoneos}" clang -target "${TARGET:-arm64-apple-ios12.0}" -O1 -Wno-unused-function -Wno-unguarded-availability-new -dynamiclib -install_name @rpath/libunfair_locks.dylib \
  -o ../resources/example_binaries/libunfair_locks.dylib unfair_locks.c
