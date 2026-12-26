#!/usr/bin/env bash
set -e

function build_framework() {
  xcrun -sdk iphoneos clang -o "$1"/"$1" "$1"/"$1".m -shared -lobjc -m32 -arch armv7 -miphoneos-version-min=7.1 -framework "$2" && \
  mv "$1"/"$1" "$1"/"$1"32 && \
  xcrun -sdk iphoneos clang -o "$1"/"$1" "$1"/"$1".m -shared -lobjc -m64 -arch arm64 -miphoneos-version-min=7.1 -framework "$2" && \
  mv "$1"/"$1" "$1"/"$1"64 && \
  lipo -create "$1"/"$1"32 "$1"/"$1"64 -output "$1"/"$1" && \
  rm "$1"/"$1"32 "$1"/"$1"64 && \
  mkdir -p ../../../resources/ios/7.1/System/Library/PrivateFrameworks/"$1".framework && \
  mv "$1"/"$1" ../../../resources/ios/7.1/System/Library/PrivateFrameworks/"$1".framework/
}

build_framework FindMyDevice "Foundation"
build_framework ManagedConfiguration "Foundation"
build_framework MobileSystemServices "Foundation"
build_framework CrashReporterSupport "Foundation"
build_framework MobileKeyBag "CoreFoundation"
build_framework IOMobileFramebuffer "CoreFoundation"
build_framework MobileWiFi "CoreFoundation"

# For 64-bit code only, as the SystemConfiguration that loads it
xcrun -sdk iphoneos clang -o CaptiveNetwork/CaptiveNetwork CaptiveNetwork/CaptiveNetwork.m -O2 -shared -m64 -arch arm64 -miphoneos-version-min=7.1 \
  -framework CoreFoundation -framework SystemConfiguration -install_name /System/Library/PrivateFrameworks/CaptiveNetwork.framework/CaptiveNetwork && \
  mkdir -p ../../../resources/ios/7.1/System/Library/PrivateFrameworks/CaptiveNetwork.framework && \
  mv CaptiveNetwork/CaptiveNetwork ../../../resources/ios/7.1/System/Library/PrivateFrameworks/CaptiveNetwork.framework/
