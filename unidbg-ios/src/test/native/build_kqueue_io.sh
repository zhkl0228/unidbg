#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O1 -fblocks -dynamiclib -install_name @rpath/libkqueue_io.dylib \
  -o ../resources/example_binaries/libkqueue_io.dylib kqueue_io.c
