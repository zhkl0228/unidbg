#!/usr/bin/env bash
# Builds SQLite, the version of iOS 27, for 64-bit iOS out of its sources, see README.md.
# Usage: build.sh [folder for the sources], by default a new temporary one
set -e
cd "$(dirname "$0")"

NAME=sqlite-src-3540000
SHA256=8847659821e0c5116bd14a94644c82ba932b2d9a05ac81af2e34af814aad7c58
HERE="$PWD"
LIBRARY="$PWD/../../../resources/ios/override/usr/lib/libsqlite3.dylib"
WORK="${1:-$(mktemp -d)}"

if [ ! -d "$WORK/$NAME" ]; then
  curl -sSf -o "$WORK/$NAME.zip" "https://sqlite.org/2026/$NAME.zip"
  echo "$SHA256  $WORK/$NAME.zip" | shasum -a 256 -c - > /dev/null
  unzip -q -d "$WORK" "$WORK/$NAME.zip"
  patch -s -p1 -d "$WORK/$NAME" < persistent_wal.patch
fi

cd "$WORK/$NAME"
# One file of all sources. The parser has to know of the LIMIT of UPDATE and DELETE when it is made.
[ -f sqlite3.c ] || { ./configure --enable-update-limit && make sqlite3.c; } > build.log

xcrun -sdk iphoneos clang -target arm64-apple-ios12.0 -O2 -DNDEBUG -DSQLITE_CORE -w -I"$HERE" -I. -Isrc \
  -fvisibility=hidden '-DSQLITE_API=__attribute__((visibility("default")))' \
  -dynamiclib -Wl,-not_for_dyld_shared_cache -Wl,-dead_strip \
  -install_name /usr/lib/libsqlite3.dylib -compatibility_version 9 -current_version 382 -o "$LIBRARY" "$HERE/apple.c"
xcrun strip -x "$LIBRARY"
