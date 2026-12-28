#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
OUT=../resources/example_binaries
build() {
  xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O1 -fobjc-arc -framework Foundation -dynamiclib -install_name @rpath/"$1" -o $OUT/"$1" dlopen.m "${@:2}"
}
build libdlopen_inner.dylib -DINNER
build libdlopen_outer.dylib -DOUTER -L$OUT -ldlopen_inner
build libdlopen_ring1.dylib -DRING=1 -Wl,-undefined,dynamic_lookup
build libdlopen_ring2.dylib -DRING=2 -L$OUT -ldlopen_ring1
build libdlopen_ring1.dylib -DRING=1 -L$OUT -ldlopen_ring2
build libdlopen.dylib
xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O1 -dynamiclib -install_name @rpath/libinit_steps.dylib -Wl,-no_data_const -o $OUT/libinit_steps.dylib init_steps.c
