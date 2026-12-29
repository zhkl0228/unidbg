#!/usr/bin/env bash
# Builds src/test/resources/guest.apk, the app of ArtAppTest.
#
# NDK_HOME  the directory of the NDK, such as that of r25c
# R8        r8.jar, such as https://dl.google.com/android/maven2/com/android/tools/r8/9.6.3/r8-9.6.3.jar
# AAPT2     the program aapt2 of https://dl.google.com/android/maven2/com/android/tools/build/aapt2/9.5.3-16666295/aapt2-9.5.3-16666295-osx.jar
# APKSIG    https://dl.google.com/android/maven2/com/android/tools/build/apksig/9.5.3/apksig-9.5.3.jar
# FRAMEWORK system/framework/framework-res.apk of a SystemImage
set -e
cd "$(dirname "$0")"
work=$(mktemp -d)
"$NDK_HOME/ndk-build" NDK_PROJECT_PATH=. APP_BUILD_SCRIPT=./Android.mk NDK_APPLICATION_MK=./Application.mk NDK_OUT="$work/obj" NDK_LIBS_OUT="$work/app/lib"
javac --release 11 -d "$work/stubs" $(find stubs -name '*.java')
javac --release 11 -cp "$work/stubs" -d "$work/classes" Guest.java App.java Factory.java Provider.java
java -cp "$R8" com.android.tools.r8.D8 --release --min-api 26 --classpath "$work/stubs" --output "$work/app" "$work"/classes/com/example/*.class
"$AAPT2" compile --dir res -o "$work/res.zip"
"$AAPT2" link --manifest AndroidManifest.xml -I "$FRAMEWORK" -A assets -o "$work/guest.apk" "$work/res.zip"
(cd "$work/app" && zip -q -X -r "$work/guest.apk" classes.dex lib)
keytool -genkeypair -keystore "$work/key" -storepass android -keyalg RSA -keysize 2048 -validity 10000 -dname CN=unidbg
java -cp "$APKSIG" Sign.java "$work/key" "$work/guest.apk" ../../resources/guest.apk
rm -r "$work"
