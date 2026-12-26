#!/usr/bin/env bash
# Builds the libraries of Swift for 64-bit iOS out of their sources, see README.md.
# Usage: build.sh [folder for the sources and the build], by default a new temporary one. What it has already of the sources stays.
set -e
cd "$(dirname "$0")"

VERSION=6.4.4
DEPLOYMENT_TARGET=15.0
TARGET="arm64-apple-ios$DEPLOYMENT_TARGET"
RESOURCES="$PWD/../../../resources/ios/override/usr/lib/swift"
WORK="$(cd "${1:-$(mktemp -d)}" && pwd)"
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
BIN="$(dirname "$(xcrun -f swiftc)")"
SWIFT="$WORK/swift"

if ! "$BIN/swiftc" --version 2>&1 | grep -q "Swift version $VERSION "; then
  echo "The sources of Swift $VERSION need the compiler of that version" >&2
  exit 1
fi

# sources FOLDER REPOSITORY TAG PATH...
sources() {
  if [ ! -d "$WORK/$1" ]; then
    git -c advice.detachedHead=false clone --quiet --depth 1 --filter=blob:none --sparse --branch "$3" "https://github.com/$2" "$WORK/$1"
    git -C "$WORK/$1" sparse-checkout set "${@:4}"
  fi
}

sources swift swiftlang/swift "swift-$VERSION-RELEASE" Runtimes stdlib include/swift lib/ABI lib/Basic lib/Demangling lib/Threading utils
sources regex/swift-experimental-string-processing swiftlang/swift-experimental-string-processing "swift-$VERSION-RELEASE" Sources
sources swift-foundation swiftlang/swift-foundation "swift-$VERSION-RELEASE" \
  Sources/FoundationEssentials/Locale Sources/FoundationInternationalization/Locale
sources swift-system apple/swift-system 1.9.1 Sources
sources swift-crypto apple/swift-crypto 5.4.0 Sources
sources swift-5.4.3 swiftlang/swift swift-5.4.3-RELEASE stdlib/public/Darwin stdlib/public/Platform stdlib/public/SwiftShims
sources swift-5.2.5 swiftlang/swift swift-5.2.5-RELEASE stdlib/public/Darwin

# The libraries of the language, by the build of Swift itself

cmake "-DStringProcessing_ROOT_DIR=$WORK/regex" -P "$SWIFT/Runtimes/Resync.cmake"

# The availability is that of the library itself, whose functions all are there
SWIFT_FLAGS=(-runtime-compatibility-version none -Xfrontend -disable-availability-checking -no-stdlib-rpath
  -enable-upcoming-feature ConciseMagicFile # or #file is the path here
  -Xfrontend -disable-autolinking-runtime-compatibility-concurrency -Xfrontend -disable-autolinking-runtime-compatibility-dynamic-replacements)
OPTIONS=(-G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON
  "-DCMAKE_OSX_SYSROOT=$SDK" -DCMAKE_OSX_ARCHITECTURES=arm64 "-DCMAKE_OSX_DEPLOYMENT_TARGET=$DEPLOYMENT_TARGET"
  "-DCMAKE_C_COMPILER=$BIN/clang" "-DCMAKE_CXX_COMPILER=$BIN/clang++" "-DCMAKE_Swift_COMPILER=$BIN/swiftc"
  "-DCMAKE_C_COMPILER_TARGET=$TARGET" "-DCMAKE_CXX_COMPILER_TARGET=$TARGET" "-DCMAKE_Swift_COMPILER_TARGET=$TARGET"
  "-DCMAKE_Swift_FLAGS=${SWIFT_FLAGS[*]}" "-DCMAKE_CXX_FLAGS=-I$WORK/Core/include -ffile-prefix-map=$WORK/= -Wno-#warnings"
  -DCMAKE_BUILD_WITH_INSTALL_NAME_DIR=ON -DCMAKE_INSTALL_NAME_DIR=/usr/lib/swift)

cmake -S "$SWIFT/Runtimes/Core" -B "$WORK/Core" "${OPTIONS[@]}" \
  -C "$SWIFT/Runtimes/Core/cmake/caches/Vendors/Apple/arm64-iPhoneOS.cmake" \
  -DSwiftCore_ENABLE_CONCURRENCY=ON -DSwiftCore_ENABLE_CRASH_REPORTER_CLIENT=OFF -DSwiftCore_ENABLE_REMOTE_MIRROR=OFF \
  -DSwiftCore_ENABLE_STDLIB_TRACING=OFF -DSwiftCore_OPTIMIZATION_REMARKS=OFF \
  "-Ddispatch_IMPLIB=$SDK/usr/lib/libSystem.tbd" "-Ddispatch_INCLUDE_DIR=$SDK/usr/include"
cmake --build "$WORK/Core"
for project in StringProcessing Observation Synchronization Distributed Volatile; do
  cmake -S "$SWIFT/Runtimes/Supplemental/$project" -B "$WORK/$project" "${OPTIONS[@]}" "-DSwiftCore_DIR=$WORK/Core/cmake/SwiftCore" \
    "-DSwift${project}_ENABLE_LIBRARY_EVOLUTION=ON" "-DSwift${project}_ENABLE_PRESPECIALIZATION=ON"
  cmake --build "$WORK/$project"
done
find "$WORK"/{Core,StringProcessing,Observation,Synchronization,Distributed,Volatile} -name "libswift*.dylib" -type f -not -path "*.dSYM/*" | while read -r library; do
  xcrun strip -x -o "$RESOURCES/$(basename "$library")" "$library"
done

# The overlays: what a framework or a library of the system has for Swift

OVERLAYS="$WORK/overlays"
OBJECTS="$OVERLAYS/build"
rm -rf "$OVERLAYS"
mkdir -p "$OBJECTS" "$OVERLAYS/System"

FROM_5_4_3=(CoreFoundation CoreGraphics Dispatch ObjectiveC)
FROM_5_2_5=(Accelerate ARKit AssetsLibrary AVFoundation CallKit CloudKit Compression Contacts CoreAudio CoreData CoreImage CoreLocation CoreMedia
  GameplayKit GLKit HomeKit Intents MapKit MediaPlayer Metal MetalKit ModelIO NaturalLanguage os Photos QuartzCore SceneKit simd SpriteKit UIKit
  Vision XPC)
for module in "${FROM_5_4_3[@]}"; do
  cp -R "$WORK/swift-5.4.3/stdlib/public/Darwin/$module" "$OVERLAYS/"
done
for module in "${FROM_5_2_5[@]}"; do
  cp -R "$WORK/swift-5.2.5/stdlib/public/Darwin/$module" "$OVERLAYS/"
done
cp -R "$WORK/swift-5.4.3/stdlib/public/SwiftShims" "$OVERLAYS/shims"
cp -R Darwin Foundation "$OVERLAYS/"
cp -R "$WORK/swift-crypto/Sources/Crypto" "$OVERLAYS/CryptoKit"
cp -R "$WORK/swift-crypto/Sources/CryptoBoringWrapper" "$OVERLAYS/"
cp "$WORK"/swift-5.4.3/stdlib/public/Platform/{Darwin.swift.gyb,MachError.swift,POSIXError.swift,Platform.swift,TiocConstants.swift,tgmath.swift.gyb} "$OVERLAYS/Darwin/"
cp "$SWIFT"/stdlib/private/OSLog/OSLog*.swift "$OVERLAYS/os/"
find "$WORK/swift-system/Sources/System" -name "*.swift" -not -path "*/IORing/*" -exec cp {} "$OVERLAYS/System/" \;
cp "$WORK/swift-system/Sources/CSystem/shims.c" "$OVERLAYS/System/"
cp "$WORK"/swift-foundation/Sources/{FoundationEssentials/Locale/Locale+{Components,Language},FoundationInternationalization/Locale/Locale+Components_ICU}.swift \
  "$OVERLAYS/Foundation/"
rm "$OVERLAYS"/CloudKit/{CKRecord_Reference,CKShare_Participant}.swift "$OVERLAYS/os/OSLogTestHelper.swift"

for patch in patches/*.patch; do
  patch -s -p1 -d "$OVERLAYS" < "$patch"
done
for module in Dispatch ModelIO os QuartzCore; do
  cp "$module/Newer.swift" "$OVERLAYS/$module/"
done
cp overlay_shims.modulemap "$OVERLAYS/shims/module.modulemap"

# CGFloat is in CoreFoundation since iOS 16, with the names of its symbols still those of CoreGraphics
sed "/^@_exported import CoreGraphics$/d" "$OVERLAYS/CoreGraphics/CGFloat.swift.gyb" | perl -0pe \
  's/^((?:\@frozen\npublic struct|\@_transparent\npublic func|public func|public struct|extension)[ \n])/\@available(iOS 8.0, *)\n\@_originallyDefinedIn(module: "CoreGraphics", iOS 8.0)\n$1/mg' \
  > "$OVERLAYS/CoreFoundation/CGFloat.swift.gyb"
rm "$OVERLAYS/CoreGraphics/CGFloat.swift.gyb"
for file in "$OVERLAYS"/Foundation/*.swift; do
  perl -0pi Foundation/newer.pl "$file"
done

# overlay MODULE [argument of the compiler...]: builds the sources of the folder into the library
overlay() {
  local folder="$OVERLAYS/$1" objects=() underlying=() file
  while read -r file; do
    python3 "$SWIFT/utils/gyb" -DCMAKE_SIZEOF_VOID_P=8 --line-directive= -o "${file%.gyb}" "$file"
  done < <(find "$folder" -name "*.gyb")
  while read -r file; do
    objects+=("$OBJECTS/$1-$(basename "$file").o")
    xcrun -sdk iphoneos clang -target "$TARGET" -O2 -I "$OVERLAYS/shims" -I "$folder/shims" -I "$WORK/swift-system/Sources/CSystem/include" \
      -c -o "$OBJECTS/$1-$(basename "$file").o" "$file"
  done < <(find "$folder" -name "*.c" -o -name "*.cpp" -o -name "*.m" -o -name "*.mm")
  if [ -d "$SDK/System/Library/Frameworks/$1.framework" ]; then
    underlying=(-framework "$1")
  fi
  xcrun -sdk iphoneos swiftc -target "$TARGET" -O -wmo -parse-as-library -swift-version 5 -enable-library-evolution "${SWIFT_FLAGS[@]}" -suppress-warnings \
    -module-link-name "swift$1" -Xfrontend -autolink-force-load -I "$OVERLAYS/shims" -Xcc -Wno-everything ${underlying[@]+"${underlying[@]}"} -emit-library \
    -Xlinker -dead_strip_dylibs -Xlinker -install_name -Xlinker "/usr/lib/swift/libswift$1.dylib" -o "$OBJECTS/libswift$1.dylib" "${@:2}" \
    "$folder"/*.swift ${objects[@]+"${objects[@]}"}
  xcrun strip -x -o "$RESOURCES/libswift$1.dylib" "$OBJECTS/libswift$1.dylib"
}

# overlay_of MODULE [argument of the compiler...]: one that adds to a module in C
overlay_of() {
  overlay "$1" -module-name "$1" -import-underlying-module "${@:2}"
}

overlay_of Darwin -Xfrontend -disable-all-autolinking -lswiftCore
# Newer systems have parts of it in libraries of their own
for name in _Builtin_float _DarwinFoundation1 _DarwinFoundation2 _DarwinFoundation3 _errno _math _signal _stdio _time sys_time unistd; do
  echo "const char force_load __asm(\"__swift_FORCE_LOAD_\$_swift$name\") = 0;" > "$OBJECTS/$name.c"
  xcrun -sdk iphoneos clang -target "$TARGET" -dynamiclib -install_name "/usr/lib/swift/libswift$name.dylib" -Wl,-reexport_library,"$OBJECTS/libswiftDarwin.dylib" \
    -o "$RESOURCES/libswift$name.dylib" "$OBJECTS/$name.c"
done

overlay_of CoreFoundation
overlay_of CoreGraphics -Xlinker -reexport_library -Xlinker "$OBJECTS/libswiftCoreFoundation.dylib"
overlay_of Dispatch -Xlinker -weak_framework -Xlinker Combine
overlay_of ObjectiveC
for module in "${FROM_5_2_5[@]}"; do
  case "$module" in
    Compression) overlay_of "$module" -lcompression ;;
    *) overlay_of "$module" ;;
  esac
done

SYSTEM_VERSIONS=()
for version in 0.0.1 0.0.2 0.0.3 1.1.0 1.1.1 1.2.0 1.2.1 1.3.0 1.3.1 1.3.2 1.4.0 1.7.0 1.9.0 199; do
  SYSTEM_VERSIONS+=(-enable-experimental-feature "AvailabilityMacro=System $version:iOS 8.0")
done
overlay System -module-name System "${SYSTEM_VERSIONS[@]}" -enable-experimental-feature Lifetimes -D SYSTEM_PACKAGE_DARWIN \
  -I "$WORK/swift-system/Sources/CSystem/include" -I "$WORK/swift-system/Sources/CSystemStatFS"

# What newer systems added to Foundation, whose own library here has no sources. SE and Se are Encodable and Decodable: see _CodedCalendarIdentifier.
CODED=()
for protocol in SE Se; do
  CODED+=(-Xlinker -alias -Xlinker "_\$s15FoundationNewer24_CodedCalendarIdentifierV${protocol}AAMc" -Xlinker "_\$s10Foundation8CalendarV10IdentifierO${protocol}AAMc")
done
mv "$OVERLAYS/Foundation" "$OVERLAYS/Foundation_additions"
overlay Foundation_additions -module-name FoundationNewer -package-name unidbg -enable-experimental-feature "AvailabilityMacro=FoundationPreview 6.2:iOS 8.0" \
  -I "$OVERLAYS/Foundation_additions/shims" "$PWD/../../../resources/ios/7.1/usr/lib/libicucore.A.dylib" -lc++ "${CODED[@]}"

# CryptoKit is swift-crypto, which has BoringSSL and XKCP inside where that of Apple uses corecrypto

CRYPTO="$OBJECTS/crypto"
FRAMEWORK="$RESOURCES/../../../System/Library/Frameworks/CryptoKit.framework"
mkdir -p "$CRYPTO" "$FRAMEWORK"

# crypto_objects FOLDER [argument of clang...]: compiles the files whose names it reads
crypto_objects() {
  local file
  while read -r file; do
    (cd "$WORK/swift-crypto/Sources/$1" && xcrun -sdk iphoneos clang -target "$TARGET" -Os -fvisibility=hidden -w "-ffile-prefix-map=$WORK/=" -I include "${@:2}" \
      -c -o "$CRYPTO/$1-${file//\//_}.o" "$file")
  done
}

(cd "$WORK/swift-crypto/Sources/CCryptoBoringSSL" && find crypto gen third_party -name "*.cc" -o -name "*-apple.S") |
  grep -v -e x86 -e 586 -e "^crypto/bio/connect.cc" -e "^crypto/bio/socket" | crypto_objects CCryptoBoringSSL -std=c++17 -fno-exceptions -fno-rtti
(cd "$WORK/swift-crypto/Sources/CXKCP" && find . -name "*.c") | crypto_objects CXKCP -DXKCP_has_KeccakP1600 -I FIPS202-opt64
(cd "$WORK/swift-crypto/Sources/CXKCPShims" && find . -name "*.c") | crypto_objects CXKCPShims -I ../CXKCP/include

find "$OVERLAYS/CryptoKit" -name "*.gyb" -delete # what comes out of them is there as well
python3 "$SWIFT/utils/gyb" --line-directive= -o "$OVERLAYS/CryptoKit/SecureEnclave.swift" CryptoKit/SecureEnclave.swift.gyb
# These are the sources of the module itself, not of the one that passes on the CryptoKit of the system
find "$OVERLAYS/CryptoKit" "$OVERLAYS/CryptoBoringWrapper" -name "*.swift" -exec perl -pi -e \
  's/canImport\((?:CryptoKit|FoundationEssentials)\)/UNIDBG_NEVER/g; s/(?<![\w.])Crypto\.(?=[DEKM])/CryptoKit./g' {} +
# Nothing that uses BoringSSL can be inlined into a target, which is an error for a library that may change
find "$OVERLAYS/CryptoKit" -path "*BoringSSL/*" -name "*.swift" -exec perl -pi -e 's/^ *\@(?:inlinable|usableFromInline)\n//; s/\@(?:inlinable|usableFromInline) //g' {} +

# crypto_swift MODULE [argument of the compiler...]
crypto_swift() {
  find "$OVERLAYS/$1" -name "*.swift" -print0 | xargs -0 xcrun -sdk iphoneos swiftc -target "$TARGET" -O -wmo -parse-as-library -swift-version 5 "${SWIFT_FLAGS[@]}" \
    -suppress-warnings -module-name "$1" -package-name swift_crypto -D CRYPTO_IN_SWIFTPM -enable-experimental-feature CheckImplementationOnly \
    -enable-experimental-feature Lifetimes -enable-experimental-feature SourceWarningControl -enable-upcoming-feature MemberImportVisibility \
    -I "$WORK/swift-crypto/Sources/CCryptoBoringSSL/include" -I "$WORK/swift-crypto/Sources/CXKCP/include" -I "$WORK/swift-crypto/Sources/CXKCPShims/include" \
    -I "$CRYPTO" "${@:2}"
}

crypto_swift CryptoBoringWrapper -static -emit-module -emit-module-path "$CRYPTO/CryptoBoringWrapper.swiftmodule" -c -o "$CRYPTO/CryptoBoringWrapper.o"
crypto_swift CryptoKit -enable-library-evolution -emit-library -Xlinker -dead_strip -Xlinker -dead_strip_dylibs -lc++ \
  -Xlinker -unexported_symbol -Xlinker '_$s19CryptoBoringWrapper*' -Xlinker -install_name -Xlinker /System/Library/Frameworks/CryptoKit.framework/CryptoKit \
  -o "$OBJECTS/CryptoKit" "$CRYPTO"/*.o
xcrun strip -x -o "$FRAMEWORK/CryptoKit" "$OBJECTS/CryptoKit"
