#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

# NAME SDK
function build() {
  xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O1 -Wno-deprecated-declarations -Wno-nonnull -fobjc-arc -framework Foundation -dynamiclib \
    -install_name @rpath/"$1" -o ../resources/example_binaries/"$1" urls.m
  xcrun vtool -set-build-version ios 12.0 "$2" -replace -output ../resources/example_binaries/"$1" ../resources/example_binaries/"$1"
}

build liburls_16.dylib 16.4
build liburls_17.dylib 17.0
