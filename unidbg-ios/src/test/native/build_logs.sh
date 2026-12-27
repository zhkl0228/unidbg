#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk iphoneos clang -target arm64-apple-ios13.0 -O1 -fobjc-arc -Wno-deprecated-declarations -framework Foundation \
  -dynamiclib -install_name @rpath/liblogs.dylib -o ../resources/example_binaries/liblogs.dylib logs.m
