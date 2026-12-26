#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk "${SDK:-iphoneos}" clang -target "${TARGET:-arm64-apple-ios12.0}" -O1 -fobjc-arc -Wno-deprecated-declarations -dynamiclib \
  -framework Foundation -framework Security \
  -install_name @rpath/libconnection.dylib -o ../resources/example_binaries/libconnection.dylib connection.m
