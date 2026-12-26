#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
OUT=../resources/example_binaries
CLANG="xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O1 -Wno-deprecated-declarations -Wno-unguarded-availability-new -fobjc-arc -framework Foundation -framework CoreTelephony -framework IOKit"
$CLANG -dynamiclib -install_name @rpath/libmobile_gestalt.dylib -o $OUT/libmobile_gestalt.dylib mobile_gestalt.m
$CLANG -o $OUT/entitled mobile_gestalt.m
codesign --force --sign - --entitlements entitled.plist $OUT/entitled
