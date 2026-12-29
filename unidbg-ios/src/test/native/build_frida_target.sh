#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O2 -fobjc-arc -dynamiclib -install_name @rpath/libfrida_target.dylib -framework Foundation \
  -o ../resources/example_binaries/libfrida_target.dylib frida_target.m ../../../../unidbg-android/src/test/native/android/frida_target.c
xcrun clang -target arm64-apple-macos14.0 -O2 -fobjc-arc -dynamiclib -install_name @rpath/libfrida_target.dylib -framework Foundation \
  -o ../resources/example_binaries/macos/libfrida_target.dylib frida_target.m ../../../../unidbg-android/src/test/native/android/frida_target.c
