#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk "${SDK:-iphoneos}" clang -target "${TARGET:-arm64-apple-ios17.4}" -O1 -Wno-unused-function -Wno-unguarded-availability-new -lsqlite3 -dynamiclib \
  -install_name @rpath/libsqlite_test.dylib -o ../resources/example_binaries/libsqlite_test.dylib sqlite.c
