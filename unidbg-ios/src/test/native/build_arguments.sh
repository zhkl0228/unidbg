#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
OUT=../resources/example_binaries
build() { # VERSION FILE FLAG...
  xcrun -sdk iphoneos clang -target arm64-apple-ios"$1" -O1 -fobjc-arc -framework Foundation -o $OUT/"$2" arguments.m "${@:3}"
}
build 15.0 libarguments_offsets.dylib -dynamiclib -install_name @rpath/libarguments_offsets.dylib -Wl,-init_offsets
build 12.0 libarguments_pointers.dylib -dynamiclib -install_name @rpath/libarguments_pointers.dylib -DLATE
build 12.0 arguments -DPROGRAM
