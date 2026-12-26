#!/usr/bin/env bash
# Builds libc++ and libc++abi of LLVM for 64-bit iOS, as those of iOS 7.1 lack much of what C++14 and later need.
# Usage: build.sh [folder for the sources and the build], by default a new temporary one
set -e
cd "$(dirname "$0")"

VERSION=23.1.8
TARGET=arm64-apple-ios12.0
RESOURCES="$PWD/../../../resources/ios/override/usr/lib"
WORK="${1:-$(mktemp -d)}"
LLVM="$WORK/llvm"
APPLE="$WORK/apple.o"

if [ ! -d "$LLVM" ]; then
  git clone --quiet --depth 1 --filter=blob:none --sparse --branch "llvmorg-$VERSION" https://github.com/llvm/llvm-project "$LLVM"
  git -C "$LLVM" sparse-checkout set runtimes libcxx libcxxabi cmake llvm/cmake llvm/utils/llvm-lit libc
  # iOS 7.1 has posix_memalign, but not aligned_alloc
  sed -i '' 's/^#  elif !defined(__ANDROID__).*/#  elif 0/' "$LLVM/libcxx/src/include/aligned_alloc.h"
fi

xcrun -sdk iphoneos clang++ -c -std=c++2b -Os -fvisibility=hidden -target "$TARGET" -o "$APPLE" apple.cpp
git -C "$LLVM" checkout --quiet libcxxabi/lib/new-delete.exp
nm -gjU "$APPLE" >> "$LLVM/libcxxabi/lib/new-delete.exp"

cmake -G Ninja -S "$LLVM/runtimes" -B "$WORK/build" -C "$LLVM/libcxx/cmake/caches/Apple.cmake" \
  -DLLVM_ENABLE_RUNTIMES="libcxx;libcxxabi" -DLLVM_DEFAULT_TARGET_TRIPLE="$TARGET" \
  -DCMAKE_OSX_SYSROOT="$(xcrun --sdk iphoneos --show-sdk-path)" -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET= \
  -DCMAKE_C_COMPILER_TARGET="$TARGET" -DCMAKE_CXX_COMPILER_TARGET="$TARGET" -DCMAKE_ASM_COMPILER_TARGET="$TARGET" \
  -DCMAKE_BUILD_WITH_INSTALL_NAME_DIR=ON \
  -DLIBCXX_LIBRARY_VERSION="$VERSION" -DLIBCXXABI_LIBRARY_VERSION="$VERSION" -DLIBCXXABI_ADDITIONAL_LIBRARIES="$APPLE" \
  -DLIBCXX_INCLUDE_TESTS=OFF -DLIBCXXABI_INCLUDE_TESTS=OFF -DLIBCXX_INCLUDE_BENCHMARKS=OFF -DLIBCXX_INCLUDE_DOCS=OFF
cmake --build "$WORK/build" --target cxx_shared cxxabi_shared

# The names of resources have a p for each +
xcrun strip -x -o "$RESOURCES/libcpp.1.dylib" "$WORK/build/lib/libc++.1.dylib"
xcrun strip -x -o "$RESOURCES/libcppabi.dylib" "$WORK/build/lib/libc++abi.dylib"
xcrun install_name_tool -id /usr/lib/libc++abi.dylib "$RESOURCES/libcppabi.dylib"
xcrun install_name_tool -change /usr/lib/libc++abi.1.dylib /usr/lib/libc++abi.dylib "$RESOURCES/libcpp.1.dylib"
