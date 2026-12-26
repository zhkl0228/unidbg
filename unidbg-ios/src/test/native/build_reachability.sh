#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O1 -Wno-deprecated-declarations -Wno-unguarded-availability-new -fobjc-arc -framework Foundation -framework SystemConfiguration \
  -framework Network -dynamiclib -install_name @rpath/libreachability.dylib -o ../resources/example_binaries/libreachability.dylib reachability.m
