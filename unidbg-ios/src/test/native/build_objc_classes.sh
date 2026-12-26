#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

for version in 12 13 17; do
  xcrun -sdk iphoneos clang -target arm64-apple-ios$version.0 -O1 -fobjc-arc -framework Foundation -dynamiclib -install_name @rpath/libobjc_classes_$version.dylib \
    -o ../resources/example_binaries/libobjc_classes_$version.dylib objc_classes.m
done
