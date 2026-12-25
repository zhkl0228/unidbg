#!/usr/bin/env bash
# To check the values on a Mac, make a volume and run the functions of the library natively:
#   hdiutil create -size 20m -fs HFSX -volname file_stat volume.dmg && hdiutil attach -mountpoint volume volume.dmg
#   clang -DROOT='"'$PWD/volume'"' -dynamiclib -o file_stat.dylib file_stat.c
set -e
cd "$(dirname "$0")"

xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O1 -dynamiclib -install_name @rpath/libfile_stat.dylib \
  -o ../resources/example_binaries/libfile_stat.dylib file_stat.c
