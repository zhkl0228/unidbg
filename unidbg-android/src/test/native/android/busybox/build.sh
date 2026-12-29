#!/usr/bin/env bash
# Builds src/test/resources/example_binaries/busybox: BusyBox for arm64, for the libraries of Android 16.
#
# The source is not changed. Of the configuration for the NDK, which is for 32-bit ARM and an old GCC, these differ:
# - the compiler and its options, and a PIE with segments for pages of 16 KB
# - BB_GLOBAL_CONST is empty: clang takes a const pointer to stay NULL, see include/libbb.h
# - no code for SHA of x86, which does not compile for others
set -e

VERSION=1.37.0
SHA256=3311dff32e746499f4df0d5df04d7eb396382d7e108bb9250e7b519b837043a4

OUTPUT=$(cd "$(dirname "$0")/../../../resources/example_binaries" && pwd)/busybox
BIN=$(echo "$NDK_HOME"/toolchains/llvm/prebuilt/*/bin)
DIR=$(mktemp -d)
trap 'rm -rf "$DIR"' EXIT
cd "$DIR"

curl -fLO "https://busybox.net/downloads/busybox-$VERSION.tar.bz2"
echo "$SHA256  busybox-$VERSION.tar.bz2" | shasum -a 256 -c
tar xjf "busybox-$VERSION.tar.bz2"
cd "busybox-$VERSION"

grep -vE '^(# )?CONFIG_(CROSS_COMPILER_PREFIX|SYSROOT|EXTRA_CFLAGS|EXTRA_LDFLAGS|EXTRA_LDLIBS|PIE|SHA1_HWACCEL|SHA256_HWACCEL)[= ]' configs/android_ndk_defconfig > .config
cat >> .config <<'CONFIG'
CONFIG_CROSS_COMPILER_PREFIX=""
CONFIG_SYSROOT=""
CONFIG_EXTRA_CFLAGS="-DANDROID -DBB_GLOBAL_CONST= -Wno-everything"
CONFIG_EXTRA_LDFLAGS="-Wl,-z,max-page-size=16384"
CONFIG_EXTRA_LDLIBS=""
CONFIG_PIE=y
# CONFIG_SHA1_HWACCEL is not set
# CONFIG_SHA256_HWACCEL is not set
CONFIG

TOOLS=(HOSTCC=cc CC="$BIN/aarch64-linux-android33-clang" AR="$BIN/llvm-ar" NM="$BIN/llvm-nm" STRIP="$BIN/llvm-strip" OBJCOPY="$BIN/llvm-objcopy")
(yes '' || true) | make "${TOOLS[@]}" oldconfig > /dev/null
make "${TOOLS[@]}" -j8 SKIP_STRIP=y busybox
"$BIN/llvm-strip" --strip-all -o "$OUTPUT" busybox_unstripped
