#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

OUT=../resources/example_binaries
FLAGS=(-target "${TARGET:-arm64-apple-ios12.0}" -O1 -fobjc-arc -framework Foundation languages.m)
xcrun -sdk "${SDK:-iphoneos}" clang "${FLAGS[@]}" -dynamiclib -install_name @rpath/liblanguages.dylib -o $OUT/liblanguages.dylib
xcrun -sdk "${SDK:-iphoneos}" clang "${FLAGS[@]}" -DPROGRAM -o $OUT/languages
