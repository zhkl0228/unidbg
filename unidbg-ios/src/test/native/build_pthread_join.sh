#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O1 -Wno-deprecated-declarations -dynamiclib -install_name @rpath/libpthread_join.dylib \
  -o ../resources/example_binaries/libpthread_join.dylib pthread_join.c
