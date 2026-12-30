#!/usr/bin/env bash
# Builds src/test/resources/lsposed.apk, the module of LsposedModuleTest.
#
# NDK_HOME    the directory of the NDK, such as that of r25c
# R8          r8.jar, such as https://dl.google.com/android/maven2/com/android/tools/r8/9.6.3/r8-9.6.3.jar
# AAPT2       the program aapt2 of https://dl.google.com/android/maven2/com/android/tools/build/aapt2/9.5.3-16666295/aapt2-9.5.3-16666295-osx.jar
# ANDROID_JAR android.jar of https://dl.google.com/android/repository/platform-35_r02.zip
set -e
cd "$(dirname "$0")"
work=$(mktemp -d)
xposed=../../../main/xposed
"$NDK_HOME/ndk-build" NDK_PROJECT_PATH=. APP_BUILD_SCRIPT=./Android.mk NDK_APPLICATION_MK=../guest/Application.mk NDK_OUT="$work/obj" NDK_LIBS_OUT="$work/lib"
javac --release 17 -cp "$ANDROID_JAR" -d "$work/stubs" $(find $xposed/stubs -name '*.java')
javac --release 17 -Xlint:-options -cp "$work/stubs:$ANDROID_JAR" -d "$work/api" $(find $xposed/java/io -name '*.java')
javac --release 17 -cp "$work/api:$work/stubs:$ANDROID_JAR" -d "$work/classes" *.java
java -cp "$R8" com.android.tools.r8.D8 --release --min-api 29 --lib "$ANDROID_JAR" --classpath "$work/api" --classpath "$work/stubs" --output "$work" "$work"/classes/com/example/lsposed/*.class
"$AAPT2" link --manifest AndroidManifest.xml -I "$ANDROID_JAR" -o "$work/lsposed.apk"
zip -q -X -r "$work/lsposed.apk" META-INF
(cd "$work" && zip -q -X -r "$work/lsposed.apk" classes.dex lib)
cp "$work/lsposed.apk" ../../resources/lsposed.apk
rm -r "$work"
