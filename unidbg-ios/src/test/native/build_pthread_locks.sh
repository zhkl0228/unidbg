#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk "${SDK:-iphoneos}" clang -target "${TARGET:-arm64-apple-ios12.0}" -O1 -Wno-unused-function -Wno-deprecated-declarations -dynamiclib -install_name @rpath/libpthread_locks.dylib \
  -o ../resources/example_binaries/libpthread_locks.dylib pthread_locks.c
