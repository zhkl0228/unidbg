#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

xcrun -sdk "${SDK:-iphoneos}" clang -target "${TARGET:-arm64-apple-ios17.4}" -O1 -Wno-unused-function -Wno-deprecated-declarations \
  -dynamiclib -install_name @rpath/libthread_stacks.dylib -o ../resources/example_binaries/libthread_stacks.dylib thread_stacks.c
