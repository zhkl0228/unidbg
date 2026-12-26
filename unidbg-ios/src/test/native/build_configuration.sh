#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk "${SDK:-iphoneos}" clang -target "${TARGET:-arm64-apple-ios12.0}" -O1 -Wno-deprecated-declarations -fobjc-arc -framework Foundation -framework SystemConfiguration -dynamiclib \
  -install_name @rpath/libconfiguration.dylib -o ../resources/example_binaries/libconfiguration.dylib configuration.m
