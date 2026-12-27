#!/usr/bin/env bash
# Corrects the libraries of iOS 7.1.2 that have a wrong result on the device as well, or do not know what programs for newer
# systems ask for. It can go over its own result again, but what is taken out of a source stays in the library until that of
# the firmware is put back.
set -e
cd "$(dirname "$0")"

for name in libcorecrypto libcommonCrypto libdispatch libsystem_pthread; do
  object=$(mktemp)
  xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -c -o "$object" "$name".s
  python3 repair.py ../../../resources/ios/7.1/usr/lib/system/"$name".dylib "$object"
  rm "$object"
done
