#!/bin/sh
# Builds the APKs for AppFilesTest and ApkResourcesTest: ANDROID_JAR=.../platforms/android-34/android.jar ./build.sh
# Those in src/test/resources/apk are of aapt2 2.20.
set -e
cd "$(dirname "$0")"
OUT=../../../resources/apk
aapt2 compile --dir languages/res -o languages.zip
aapt2 link -o $OUT/resources.apk -I "$ANDROID_JAR" --manifest languages/AndroidManifest.xml -A languages/assets languages.zip
aapt2 compile --dir compact/res -o compact.zip
aapt2 link -o $OUT/compact_resources.apk -I "$ANDROID_JAR" --manifest compact/AndroidManifest.xml --enable-compact-entries --enable-sparse-encoding compact.zip
rm languages.zip compact.zip
