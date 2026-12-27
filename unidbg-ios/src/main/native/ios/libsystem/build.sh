#!/usr/bin/env bash
# Builds what the libSystem of 64-bit code has on top of that of iOS 7.1: functions of later versions, most of iOS 8 to 18
set -e
cd "$(dirname "$0")"

TARGET=arm64-apple-ios12.0
FLAGS=(-target "$TARGET" -O2 -Wno-unguarded-availability -Wno-availability)
WORK="$(mktemp -d)"

for source in files.c streams.c text.c memory.c time.c threads.c locks.c log.c messages.c system.c xpc.c crypto.c simd.c dispatch.cpp objc.s; do
  options=("${FLAGS[@]}")
  [ "$source" = dispatch.cpp ] && options+=(-std=c++20 -fblocks -fno-exceptions -fno-rtti -fno-threadsafe-statics)
  xcrun -sdk iphoneos clang "${options[@]}" -c -o "$WORK/$source.o" "$source"
done
xcrun -sdk iphoneos clang "${FLAGS[@]}" -dynamiclib -nostdlib -Wl,-upward-lSystem -Wl,-upward-lobjc -Wl,-not_for_dyld_shared_cache '-Wl,-U,_OBJC_CLASS_$_OS_dispatch_source' \
  -install_name /usr/lib/system/libsystem_additions.dylib -o ../../../resources/ios/override/usr/lib/system/libsystem_additions.dylib "$WORK"/*.o
xcrun strip -x ../../../resources/ios/override/usr/lib/system/libsystem_additions.dylib
