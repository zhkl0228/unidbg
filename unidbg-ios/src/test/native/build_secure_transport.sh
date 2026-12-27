#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk "${SDK:-iphoneos}" clang -target "${TARGET:-arm64-apple-ios12.0}" -O1 -fobjc-arc -Wno-deprecated-declarations -Wno-unguarded-availability-new -Wno-nonnull -dynamiclib \
  -framework Foundation -framework Security \
  -install_name @rpath/libsecure_transport.dylib -o "${OUTPUT:-../resources/example_binaries/libsecure_transport.dylib}" secure_transport.m
