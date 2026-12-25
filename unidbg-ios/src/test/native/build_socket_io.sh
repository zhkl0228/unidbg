#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O1 -dynamiclib -install_name @rpath/libsocket_io.dylib \
  -o ../resources/example_binaries/libsocket_io.dylib socket_io.c
