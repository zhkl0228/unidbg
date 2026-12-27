#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O1 -fblocks -Wno-deprecated-declarations -dynamiclib -install_name @rpath/libtask_info.dylib \
  -o ../resources/example_binaries/libtask_info.dylib task_info.c
