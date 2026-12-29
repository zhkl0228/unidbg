#!/usr/bin/env bash
# Corrects the libraries of iOS 7.1.2 that have a wrong result on the device as well, or do not know what programs for newer
# systems ask for. It can go over its own result again, but what is taken out of a source stays in the library until that of
# the firmware is put back.
set -e
cd "$(dirname "$0")"

for library in usr/lib/libicucore.A.dylib usr/lib/system/{libcompiler_rt,libcorecrypto,libcommonCrypto,libdispatch,libsystem_pthread}.dylib \
    System/Library/Frameworks/{CoreFoundation.framework/CoreFoundation,CFNetwork.framework/CFNetwork,Security.framework/Security}; do
  object=$(mktemp)
  xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -c -o "$object" "$(basename "$library" .dylib)".s
  python3 repair.py ../../../resources/ios/7.1/"$library" "$object"
  rm "$object"
done
find ../../../resources/ios/{7.1,override} -type f -exec python3 compact_exports.py {} +
