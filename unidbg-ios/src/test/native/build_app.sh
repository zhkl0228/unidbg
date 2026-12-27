#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
OUT=../resources/example_binaries/app
mkdir -p $OUT
build() { # FILE FLAG...
  xcrun -sdk iphoneos clang -target arm64-apple-ios15.0 -O1 -fobjc-arc -framework Foundation -framework UIKit -o $OUT/"$1" app.m "${@:2}"
}
build App -DAPP
build libapp.dylib -dynamiclib -install_name @rpath/libapp.dylib
build program -DPROGRAM
