#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
RESOURCES_DIR="$SCRIPT_DIR/../../resources/natives"
# Upstream unicorn 2.1.4 and unidbg's changes to it, a commit each, on a branch of the fork
UNICORN_REPO="https://github.com/zhkl0228/unicorn"
UNICORN_BRANCH="unidbg-2.1.4"
UNICORN_COMMIT="b1a56454232151d953012330d14bb1bac8c5b2e1"
UNICORN_HOME="${UNICORN_HOME:-$HOME/git/unicorn-2.1.4}"
IMAGE_NAME="unidbg-unicorn2-builder"
NPROC=$(sysctl -n hw.ncpu 2>/dev/null || nproc 2>/dev/null || echo 4)

CLEAN=false
while [[ "$1" == --* ]]; do
    case "$1" in
        --clean) CLEAN=true; shift ;;
        *) echo "Unknown option: $1"; exit 1 ;;
    esac
done

cd "$SCRIPT_DIR"

# --- Prepare the unicorn source ---

prepare_unicorn_source() {
    if [ ! -d "$UNICORN_HOME" ]; then
        echo "  Cloning $UNICORN_BRANCH of $UNICORN_REPO into $UNICORN_HOME ..."
        git clone -b "$UNICORN_BRANCH" "$UNICORN_REPO" "$UNICORN_HOME"
        git -C "$UNICORN_HOME" checkout -q "$UNICORN_COMMIT"
    fi

    # The natives are built from UNICORN_COMMIT alone: a change to unicorn is a commit of the branch, which
    # UNICORN_COMMIT then names
    local head
    head=$(git -C "$UNICORN_HOME" rev-parse HEAD)
    if [ "$head" != "$UNICORN_COMMIT" ]; then
        echo "ERROR: $UNICORN_HOME is at $head, not at $UNICORN_COMMIT of $UNICORN_BRANCH" >&2
        exit 1
    fi
    if ! git -C "$UNICORN_HOME" diff --quiet HEAD; then
        echo "ERROR: $UNICORN_HOME has changes not committed:" >&2
        git -C "$UNICORN_HOME" diff --stat HEAD >&2
        exit 1
    fi

    # qemu/configure aborts without it (it only probes for the binary), and cmake does not
    # propagate that failure: the build would then die later on unrelated compile errors.
    if ! command -v "${PKG_CONFIG:-pkg-config}" > /dev/null; then
        echo "ERROR: '${PKG_CONFIG:-pkg-config}' not found, required by unicorn's qemu/configure (macOS: brew install pkgconf)" >&2
        exit 1
    fi
}

# --- Build unicorn static library ---

build_unicorn_lib() {
    local build_dir="$1"
    local extra_cmake_args="$2"

    prepare_unicorn_source

    if $CLEAN && [ -d "$build_dir" ]; then
        echo "  Cleaning $build_dir ..."
        rm -rf "$build_dir"
    fi

    local need_configure=false
    if [ ! -d "$build_dir" ]; then
        mkdir -p "$build_dir"
        need_configure=true
    elif [ ! -f "$build_dir/Makefile" ]; then
        need_configure=true
    fi

    pushd "$build_dir" > /dev/null
    if $need_configure; then
        echo "  Configuring in $build_dir ..."
        cmake .. -DCMAKE_BUILD_TYPE=Release \
              -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
              -DUNICORN_ARCH="arm;aarch64" \
              -DUNICORN_BUILD_TESTS=OFF \
              $extra_cmake_args
    fi
    echo "  Building in $build_dir ..."
    make -j"$NPROC" unicorn_archive
    popd > /dev/null
}

# --- macOS native builds ---

# Only the JNI entry points are exported; the code they do not reach and the local symbols are left out
OSX_LINK_ARGS=(-Wl,-exported_symbol,_Java_* -Wl,-exported_symbol,_JNI_OnLoad -Wl,-dead_strip -Wl,-x)

build_osx_arm64() {
    echo "=== Building for osx_arm64 (native) ==="

    build_unicorn_lib "$UNICORN_HOME/build_arm64" "-DCMAKE_OSX_DEPLOYMENT_TARGET=11.0"

    JAVA_INC="$(realpath "$JAVA_HOME"/include)"
    JAVA_PLATFORM_INC="$(dirname "$(find "$JAVA_INC" -name jni_md.h)")"

    xcrun -sdk macosx clang -arch arm64 -o libunicorn.dylib -shared -O3 -DNDEBUG \
      -mmacosx-version-min=11.0 "${OSX_LINK_ARGS[@]}" \
      -I "$UNICORN_HOME/include" \
      -I "$JAVA_INC" -I "$JAVA_PLATFORM_INC" \
      -fPIC -Wall -Wno-missing-braces \
      unicorn.c sample_arm.c sample_arm64.c \
      "$UNICORN_HOME/build_arm64/libunicorn.a"

    mkdir -p "$RESOURCES_DIR/osx_arm64"
    mv libunicorn.dylib "$RESOURCES_DIR/osx_arm64/"

    echo "Done: $RESOURCES_DIR/osx_arm64/libunicorn.dylib"
    ls -l "$RESOURCES_DIR/osx_arm64/libunicorn.dylib"
    echo
}

build_osx_64() {
    echo "=== Building for osx_64 (cross-compile x86_64) ==="

    build_unicorn_lib "$UNICORN_HOME/build_x86_64" \
        "-DCMAKE_C_COMPILER=$SCRIPT_DIR/cc-x86_64.sh -DCMAKE_OSX_ARCHITECTURES=x86_64 -DCMAKE_OSX_DEPLOYMENT_TARGET=10.15"

    JAVA_INC="$(realpath "$JAVA_HOME"/include)"
    JAVA_PLATFORM_INC="$(dirname "$(find "$JAVA_INC" -name jni_md.h)")"

    xcrun -sdk macosx clang -arch x86_64 -o libunicorn.dylib -shared -O3 -DNDEBUG \
      -mmacosx-version-min=10.15 "${OSX_LINK_ARGS[@]}" \
      -I "$UNICORN_HOME/include" \
      -I "$JAVA_INC" -I "$JAVA_PLATFORM_INC" \
      -fPIC -Wall -Wno-missing-braces \
      unicorn.c sample_arm.c sample_arm64.c \
      "$UNICORN_HOME/build_x86_64/libunicorn.a"

    mkdir -p "$RESOURCES_DIR/osx_64"
    mv libunicorn.dylib "$RESOURCES_DIR/osx_64/"

    echo "Done: $RESOURCES_DIR/osx_64/libunicorn.dylib"
    ls -l "$RESOURCES_DIR/osx_64/libunicorn.dylib"
    echo
}

# --- Docker builds (cross-compilation for Linux / Windows) ---

build_linux() {
    local platform=$1
    local output_dir=$2

    echo "=== Building for $output_dir ($platform) ==="

    local docker_args="--build-arg UNICORN_REPO=$UNICORN_REPO --build-arg UNICORN_COMMIT=$UNICORN_COMMIT"
    if $CLEAN; then
        docker_args="$docker_args --no-cache"
    fi

    docker build --platform "$platform" $docker_args -t "${IMAGE_NAME}-${output_dir}" .

    echo "Extracting libunicorn.so..."
    mkdir -p "$RESOURCES_DIR/$output_dir"
    CONTAINER_ID=$(docker create --platform "$platform" "${IMAGE_NAME}-${output_dir}")
    docker cp "$CONTAINER_ID:/build/jni/build/libunicorn.so" "$RESOURCES_DIR/$output_dir/libunicorn.so"
    docker rm "$CONTAINER_ID" > /dev/null

    echo "Done: $RESOURCES_DIR/$output_dir/libunicorn.so"
    ls -l "$RESOURCES_DIR/$output_dir/libunicorn.so"
    echo
}

build_windows() {
    echo "=== Building for windows_64 (MinGW cross-compilation) ==="

    local docker_args="--build-arg UNICORN_REPO=$UNICORN_REPO --build-arg UNICORN_COMMIT=$UNICORN_COMMIT"
    if $CLEAN; then
        docker_args="$docker_args --no-cache"
    fi

    docker build $docker_args -f Dockerfile.windows -t "${IMAGE_NAME}-windows_64" .

    echo "Extracting unicorn.dll..."
    mkdir -p "$RESOURCES_DIR/windows_64"
    CONTAINER_ID=$(docker create "${IMAGE_NAME}-windows_64")
    docker cp "$CONTAINER_ID:/build/jni/unicorn.dll" "$RESOURCES_DIR/windows_64/unicorn.dll"
    docker rm "$CONTAINER_ID" > /dev/null

    echo "Done: $RESOURCES_DIR/windows_64/unicorn.dll"
    ls -l "$RESOURCES_DIR/windows_64/unicorn.dll"
    echo
}

# --- Main ---

TARGET=${1:-all}

case "$TARGET" in
    osx_arm64)
        build_osx_arm64
        ;;
    osx_64)
        build_osx_64
        ;;
    osx)
        build_osx_arm64
        build_osx_64
        ;;
    linux_arm64)
        build_linux linux/arm64 linux_arm64
        ;;
    linux_64)
        build_linux linux/amd64 linux_64
        ;;
    windows_64)
        build_windows
        ;;
    docker)
        build_linux linux/arm64 linux_arm64
        build_linux linux/amd64 linux_64
        build_windows
        ;;
    all)
        build_osx_arm64
        build_osx_64
        build_linux linux/arm64 linux_arm64
        build_linux linux/amd64 linux_64
        build_windows
        ;;
    *)
        echo "Usage: $0 [--clean] [osx_arm64|osx_64|osx|linux_arm64|linux_64|windows_64|docker|all]"
        echo ""
        echo "Options:"
        echo "  --clean     Clean build (remove build dirs and rebuild from scratch)"
        echo ""
        echo "Targets:"
        echo "  osx_arm64   - macOS ARM64 (native build)"
        echo "  osx_64      - macOS x86_64 (cross-compile)"
        echo "  osx         - both macOS targets"
        echo "  linux_arm64 - Linux ARM64 (Docker)"
        echo "  linux_64    - Linux x86_64 (Docker)"
        echo "  windows_64  - Windows x86_64 (Docker + MinGW)"
        echo "  docker      - all Docker targets (linux + windows)"
        echo "  all         - all platforms (default)"
        exit 1
        ;;
esac
