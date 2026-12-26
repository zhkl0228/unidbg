#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O1 -Wno-deprecated-declarations -Wno-unguarded-availability-new -Wno-implicit-enum-enum-cast -fobjc-arc -framework UIKit -framework Foundation -framework CoreGraphics \
  -dynamiclib -install_name @rpath/libgraphics.dylib -o ../resources/example_binaries/libgraphics.dylib graphics.m
