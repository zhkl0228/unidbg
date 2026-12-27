#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

object=$(mktemp).o
build() { # LIBRARY TARGET FRAMEWORK...
  clang="xcrun -sdk ${SDK:-iphoneos} clang -target $2"
  $clang -O1 -Wno-unused-function -Wno-unguarded-availability-new -Wno-deprecated-declarations -fobjc-arc -c -o "$object" file_types.m
  $clang -framework Foundation "${@:3}" -lobjc -dynamiclib -install_name @rpath/"$1" -o ../resources/example_binaries/"$1" "$object"
}
build libfile_types.dylib "${TARGET:-arm64-apple-ios14.0}" -framework CoreServices -framework UniformTypeIdentifiers
build libolder_file_types.dylib arm64-apple-ios7.0 -framework MobileCoreServices # for FirmwareTest
rm "$object"
