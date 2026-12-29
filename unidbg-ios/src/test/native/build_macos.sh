#!/usr/bin/env bash
# The programs that HostSystemTest runs with the libraries of the Mac.
set -e
cd "$(dirname "$0")/macos"

OUT="$PWD/../../resources/example_binaries/macos"
TARGET=arm64-apple-macos14.0
CC=(xcrun clang -target $TARGET -O1 -fobjc-arc)

"${CC[@]}" -o "$OUT/foundation" foundation.m -framework Foundation
"${CC[@]}" -o "$OUT/security" security.m -framework Foundation -framework Security
"${CC[@]}" -o "$OUT/network" network.m -framework Foundation -framework Security
"${CC[@]}" -o "$OUT/drawing" drawing.m -framework AppKit
"${CC[@]}" -o "$OUT/heap" heap.c
xcrun clang++ -target $TARGET -std=c++20 -O1 -o "$OUT/cpp_program" cpp_program.cpp
xcrun swiftc -target $TARGET -enable-bare-slash-regex -O -parse-as-library -o "$OUT/swift_program" swift_program.swift

"${CC[@]}" -o "$OUT/unsandboxed" container.m -framework Foundation
cp "$OUT/unsandboxed" "$OUT/sandboxed"
codesign -f -s - -i com.github.unidbg.container --entitlements container.plist "$OUT/sandboxed"

# An app with a framework of its own, which has the symbolic links that such a one has.
info() {
  cat <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>$2</string>
    <key>CFBundleIdentifier</key>
    <string>$1</string>
    <key>CFBundlePackageType</key>
    <string>$3</string>
    <key>CFBundleShortVersionString</key>
    <string>1.2</string>
</dict>
</plist>
PLIST
}

rm -rf "$OUT/Greeting.app"
CONTENTS="$OUT/Greeting.app/Contents"
FRAMEWORK="$CONTENTS/Frameworks/Greeter.framework"
mkdir -p "$CONTENTS/MacOS" "$CONTENTS/Resources" "$FRAMEWORK/Versions/A/Resources/en.lproj"
"${CC[@]}" -dynamiclib -install_name @rpath/Greeter.framework/Versions/A/Greeter -o "$FRAMEWORK/Versions/A/Greeter" Greeter.m -framework Foundation
ln -s A "$FRAMEWORK/Versions/Current"
ln -s Versions/Current/Greeter "$FRAMEWORK/Greeter"
ln -s Versions/Current/Resources "$FRAMEWORK/Resources"
info com.github.unidbg.greeter Greeter FMWK > "$FRAMEWORK/Versions/A/Resources/Info.plist"
echo '"greeting" = "Hello, %@!";' > "$FRAMEWORK/Versions/A/Resources/en.lproj/Localizable.strings"
info com.github.unidbg.greeting Greeting APPL > "$CONTENTS/Info.plist"
echo -n "a note" > "$CONTENTS/Resources/note.txt"
"${CC[@]}" -o "$CONTENTS/MacOS/Greeting" app.m -F "$CONTENTS/Frameworks" -framework Greeter -framework Foundation -rpath @executable_path/../Frameworks
codesign -s - "$FRAMEWORK"
codesign -s - "$OUT/Greeting.app"
