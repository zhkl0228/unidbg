#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk "${SDK:-iphoneos}" clang -target "${TARGET:-arm64-apple-ios12.0}" -O1 -Wno-deprecated-declarations -Wno-unused-function -dynamiclib \
  -install_name @rpath/libnetwork_calls.dylib -o ../resources/example_binaries/libnetwork_calls.dylib network_calls.c
