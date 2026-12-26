#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk "${SDK:-iphoneos}" clang -target "${TARGET:-arm64-apple-ios12.0}" -O1 -Wno-deprecated-declarations -dynamiclib \
  -install_name @rpath/libcommon_crypto.dylib -o "${OUTPUT:-../resources/example_binaries/libcommon_crypto.dylib}" common_crypto.m
