#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk "${SDK:-iphoneos}" swiftc -target "${TARGET:-arm64-apple-ios15.0}" -O -emit-library -module-name SwiftFunctions \
  -Xlinker -install_name -Xlinker @rpath/libswift_functions.dylib -o ../resources/example_binaries/libswift_functions.dylib swift_functions.swift
