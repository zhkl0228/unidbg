#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O1 -dynamiclib -install_name @rpath/libfile_events.dylib \
  -o ../resources/example_binaries/libfile_events.dylib file_events.c
