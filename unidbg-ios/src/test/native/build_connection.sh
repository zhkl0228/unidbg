#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

# For every firmware. Linking with -fobjc-arc would need a library that Xcode has no more
clang="xcrun -sdk ${SDK:-iphoneos} clang -target ${TARGET:-arm64-apple-ios7.0}"
object=$(mktemp).o
$clang -O1 -fobjc-arc -Wno-deprecated-declarations -c -o "$object" connection.m
$clang -dynamiclib -framework Foundation -framework Security -lobjc \
  -install_name @rpath/libconnection.dylib -o ../resources/example_binaries/libconnection.dylib "$object"
rm "$object"
