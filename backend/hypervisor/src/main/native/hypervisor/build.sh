#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RESOURCES_DIR="$SCRIPT_DIR/../../resources/natives"

cd "$SCRIPT_DIR"

echo "=== Building for osx_arm64 ==="

JAVA_INC="$(realpath "$JAVA_HOME"/include)"
JAVA_PLATFORM_INC="$(dirname "$(find "$JAVA_INC" -name jni_md.h)")"

# Only the JNI entry points are exported; the code they do not reach and the local symbols are left out
xcrun -sdk macosx clang++ -arch arm64 -o libhypervisor.dylib -lobjc -shared -std=c++17 -O2 \
  -mmacosx-version-min=11.0 \
  -Wl,-exported_symbol,_Java_* -Wl,-exported_symbol,_JNI_OnLoad -Wl,-dead_strip -Wl,-x \
  -framework Hypervisor hypervisor.mm stepring.S \
  -I "$JAVA_INC" -I "$JAVA_PLATFORM_INC"

mkdir -p "$RESOURCES_DIR/osx_arm64"
mv libhypervisor.dylib "$RESOURCES_DIR/osx_arm64/"

echo "Done: $RESOURCES_DIR/osx_arm64/libhypervisor.dylib"
ls -l "$RESOURCES_DIR/osx_arm64/libhypervisor.dylib"
