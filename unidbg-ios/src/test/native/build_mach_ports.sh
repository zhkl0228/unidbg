#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O1 -fblocks -dynamiclib -install_name @rpath/libmach_ports.dylib \
  -o ../resources/example_binaries/libmach_ports.dylib mach_ports.c
