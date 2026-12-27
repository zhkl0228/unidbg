#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

# For every firmware, so what came after iOS 7 is linked weakly. Linking with -fobjc-arc would need a library that Xcode has no more
clang="xcrun -sdk iphoneos clang -target arm64-apple-ios7.0"
object=$(mktemp).o
$clang -O1 -Wno-deprecated-declarations -fobjc-arc -c -o "$object" firmware.m
$clang -framework Foundation -framework UIKit -framework AdSupport -framework CoreGraphics -framework CoreLocation -framework CoreTelephony \
  -weak_framework LocalAuthentication -framework SystemConfiguration -lobjc -dynamiclib -Wl,-U,_dns_configuration_copy,-U,_dns_configuration_free -install_name @rpath/libfirmware.dylib \
  -o ../resources/example_binaries/libfirmware.dylib "$object"
rm "$object"
