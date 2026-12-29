#!/usr/bin/env bash
# Builds src/test/resources/guest.apk, the app of ArtAppTest. Its manifest is that of no_resources.apk of unidbg-android.
#
# NDK_HOME  the directory of the NDK, such as that of r25c
# R8        r8.jar, such as https://dl.google.com/android/maven2/com/android/tools/r8/9.6.3/r8-9.6.3.jar
set -e
cd "$(dirname "$0")"
work=$(mktemp -d)
"$NDK_HOME/ndk-build" NDK_PROJECT_PATH=. APP_BUILD_SCRIPT=./Android.mk NDK_APPLICATION_MK=./Application.mk NDK_OUT="$work/obj" NDK_LIBS_OUT="$work/app/lib"
javac --release 11 -d "$work/classes" Guest.java
java -cp "$R8" com.android.tools.r8.D8 --release --min-api 26 --output "$work/app" "$work"/classes/com/example/*.class
apk=$PWD/../../resources/guest.apk
cp ../../../../../unidbg-android/src/test/resources/apk/no_resources.apk "$apk"
(cd "$work/app" && zip -q -X -r "$apk" classes.dex lib)
rm -r "$work"
