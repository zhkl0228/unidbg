#!/usr/bin/env bash
# Builds src/main/resources/com/github/unidbg/art/host.dex, the classes that the runtime in the guest gets from this module.
#
# R8        r8.jar, such as https://dl.google.com/android/maven2/com/android/tools/r8/9.6.3/r8-9.6.3.jar
set -e
cd "$(dirname "$0")"
work=$(mktemp -d)
javac --release 25 -d "$work/stubs" stubs/android/os/*.java
javac --release 25 -cp "$work/stubs" -d "$work/classes" com/github/unidbg/art/*.java
java -cp "$R8" com.android.tools.r8.D8 --release --min-api 36 --classpath "$work/stubs" --output "$work" "$work"/classes/com/github/unidbg/art/*.class
cp "$work/classes.dex" ../resources/com/github/unidbg/art/host.dex
rm -r "$work"
