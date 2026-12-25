#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O1 -dynamiclib -install_name @rpath/libsocket_message.dylib \
  -o ../resources/example_binaries/libsocket_message.dylib socket_message.c
