#!/usr/bin/env bash
# Builds src/main/resources/com/github/unidbg/art/xposed.dex and libxposed.so.
#
# NDK_HOME    the directory of the NDK, such as that of r25c
# R8          r8.jar, such as https://dl.google.com/android/maven2/com/android/tools/r8/9.6.3/r8-9.6.3.jar
# ANDROID_JAR android.jar of https://dl.google.com/android/repository/platform-35_r02.zip
set -e
cd "$(dirname "$0")"
work=$(mktemp -d)
resources=../resources/com/github/unidbg/art
"$NDK_HOME/ndk-build" NDK_PROJECT_PATH=. APP_BUILD_SCRIPT=./Android.mk NDK_APPLICATION_MK=./Application.mk NDK_OUT="$work/obj" NDK_LIBS_OUT="$work/lib"
javac --release 17 -cp "$ANDROID_JAR" -d "$work/stubs" $(find stubs -name '*.java')
javac --release 17 -Xlint:-options -cp "$work/stubs:$ANDROID_JAR" -d "$work/classes" $(find java -name '*.java')
java -cp "$R8" com.android.tools.r8.D8 --release --min-api 36 --lib "$ANDROID_JAR" --classpath "$work/stubs" --output "$work" $(find "$work/classes" -name '*.class')
cp "$work/classes.dex" $resources/xposed.dex
cp "$work/lib/arm64-v8a/libxposed.so" $resources/libxposed.so
rm -r "$work"
