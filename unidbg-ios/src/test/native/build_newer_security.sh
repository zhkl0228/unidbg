#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk "${SDK:-iphoneos}" clang -target "${TARGET:-arm64-apple-ios12.0}" -O1 -fobjc-arc -Wno-deprecated-declarations -Wno-unguarded-availability-new -dynamiclib \
  -framework Foundation -framework Security -framework LocalAuthentication \
  -install_name @rpath/libnewer_security.dylib -o "${OUTPUT:-../resources/example_binaries/libnewer_security.dylib}" newer_security.m
