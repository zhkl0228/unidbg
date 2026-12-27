#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk "${SDK:-iphoneos}" clang -target "${TARGET:-arm64-apple-ios12.0}" -O1 -Wno-unused-function -Wno-deprecated-declarations -fobjc-arc -framework Foundation -dynamiclib \
  -install_name @rpath/libfile_manager.dylib -o ../resources/example_binaries/libfile_manager.dylib file_manager.m
