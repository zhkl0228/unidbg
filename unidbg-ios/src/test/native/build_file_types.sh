#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

build() { # LIBRARY TARGET FRAMEWORK...
  xcrun -sdk "${SDK:-iphoneos}" clang -target "$2" -O1 -Wno-unused-function -Wno-unguarded-availability-new -Wno-deprecated-declarations -fobjc-arc \
    -framework Foundation -dynamiclib -install_name @rpath/"$1" "${@:3}" -o ../resources/example_binaries/"$1" file_types.m
}
build libfile_types.dylib "${TARGET:-arm64-apple-ios14.0}" -framework CoreServices -framework UniformTypeIdentifiers
build libfile_types_12.dylib arm64-apple-ios12.0 -framework MobileCoreServices # for FirmwareTest
