#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

# For every firmware. Linking with -fobjc-arc would need a library that Xcode has no more
clang="xcrun -sdk iphoneos clang -target arm64-apple-ios7.0"
object=$(mktemp).o
$clang -O1 -Wno-deprecated-declarations -fobjc-arc -c -o "$object" launch.m
$clang -framework Foundation -framework UIKit -framework CoreFoundation -framework CoreGraphics -framework QuartzCore -lobjc -o ../resources/example_binaries/app/Launch "$object"
rm "$object"
