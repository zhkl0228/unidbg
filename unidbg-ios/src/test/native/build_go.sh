#!/usr/bin/env bash
# Needs Go, https://go.dev. The library here was built with version 1.26.1.
set -e
cd "$(dirname "$0")/go"
OUT=$PWD/../../resources/example_binaries
BUILD=$(mktemp -d)
trap 'rm -rf "$BUILD"' EXIT
CLANG="xcrun -sdk iphoneos clang -target arm64-apple-ios12.0"
CC="$CLANG" CGO_ENABLED=1 GOOS=ios GOARCH=arm64 go build -trimpath -buildmode=c-archive -ldflags='-s -w' -o "$BUILD/go.a" .
$CLANG -dynamiclib -install_name @rpath/libgo_library.dylib -framework CoreFoundation -Wl,-all_load -Wl,-S,-x -o "$OUT/libgo_library.dylib" "$BUILD/go.a"
