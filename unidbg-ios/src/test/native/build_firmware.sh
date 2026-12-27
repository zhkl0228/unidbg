#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O1 -Wno-deprecated-declarations -fobjc-arc -framework Foundation -framework UIKit -framework AdSupport \
  -framework CoreGraphics -framework CoreLocation -framework CoreTelephony -framework LocalAuthentication -framework SystemConfiguration -dynamiclib \
  -install_name @rpath/libfirmware.dylib -o ../resources/example_binaries/libfirmware.dylib firmware.m
