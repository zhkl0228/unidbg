#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O1 -dynamiclib -install_name @rpath/liblocal_socket.dylib \
  -o ../resources/example_binaries/liblocal_socket.dylib local_socket.c
