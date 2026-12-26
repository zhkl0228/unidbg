#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

for version in 15 26; do
  options=()
  if [ "$version" = 26 ]; then
    options=(-D QUEUE_IS_EXECUTOR) # the compiler does not see it for an older system
  fi
  xcrun -sdk iphoneos swiftc -target arm64-apple-ios$version.0 -O -emit-library -module-name NewerSwift -disable-availability-checking ${options[@]+"${options[@]}"} \
    -Xlinker -install_name -Xlinker @rpath/libnewer_swift_$version.dylib -o ../resources/example_binaries/libnewer_swift_$version.dylib newer_swift.swift newer_frameworks.swift
done
