#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

# The same library with dyld info and with chained fixups and an exports trie
OUT=../resources/example_binaries
LIST=$(mktemp)
echo _strlen > "$LIST"
build() {
  xcrun -sdk iphoneos clang -target "$1" "-Wl,$2" -O1 -dynamiclib -install_name "@rpath/$3" -o "$OUT/$3" "${@:4}"
}
FIXUPS=(-Wl,-interposable "-Wl,-U,_provided" "-Wl,-reexported_symbols_list,$LIST" fixups.c fixups_static.c)
build arm64-apple-ios12.0 -no_fixup_chains libfixups.dylib "${FIXUPS[@]}"
build arm64-apple-ios17.0 -fixup_chains libfixups_chained.dylib "${FIXUPS[@]}"
build arm64-apple-ios17.0 -fixup_chains libfixups_provider.dylib fixups_provider.c
rm "$LIST"
