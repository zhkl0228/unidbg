#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

build() {
  xcrun -sdk "${SDK:-iphoneos}" clang++ -target "$2" -std=c++20 -O1 -fexperimental-library -Wno-unused-result '-Wno-#warnings' -dynamiclib \
    -install_name "@rpath/lib$1.dylib" -o "../resources/example_binaries/lib$1.dylib" cpp_library.cpp
}

build cpp_library "${TARGET:-arm64-apple-ios17.0}"
build cpp_library_older "${OLDER_TARGET:-${TARGET:-arm64-apple-ios12.0}}"
