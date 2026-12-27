#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

for version in 12 17; do
  xcrun -sdk iphoneos clang -target arm64-apple-ios$version.0 -O1 -Wno-deprecated-declarations -Wno-unguarded-availability-new -fobjc-arc -framework Foundation -framework CFNetwork -framework LocalAuthentication -framework QuartzCore -framework Security -dynamiclib \
    -install_name @rpath/libnewer_foundation_$version.dylib -o ../resources/example_binaries/libnewer_foundation_$version.dylib newer_foundation.m newer_foundation_methods.m newer_foundation_classes.m newer_foundation_numbers.m
done
