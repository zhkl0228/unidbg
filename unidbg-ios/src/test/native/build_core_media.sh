#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
# For a system before iOS 12.2 the functions would come from @rpath/libswiftCoreMedia.dylib
xcrun -sdk iphoneos clang -target arm64-apple-ios13.0 -O1 -framework CoreFoundation -framework CoreMedia \
  -dynamiclib -install_name @rpath/libcore_media.dylib -o ../resources/example_binaries/libcore_media.dylib core_media.c
