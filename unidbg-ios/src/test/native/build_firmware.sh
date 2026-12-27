#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"

# For every firmware, so what came after iOS 7 is linked weakly. Linking with -fobjc-arc would need a library that Xcode has no more
clang="xcrun -sdk iphoneos clang -target arm64-apple-ios7.0"
object=$(mktemp).o
absent=()
for function in dns_configuration_{copy,free} nw_path_create_{default_evaluator,evaluator_for_endpoint} nw_path_evaluator_copy_path nw_path_has_dns nw_endpoint_create_host; do
  absent+=("-Wl,-U,_$function") # private, or later than the target
done
$clang -O1 -Wno-deprecated-declarations -fobjc-arc -c -o "$object" firmware.m
$clang -framework Foundation -framework UIKit -framework AdSupport -framework CoreGraphics -framework CoreLocation -framework CoreTelephony \
  -weak_framework LocalAuthentication -framework SystemConfiguration -lobjc -dynamiclib "${absent[@]}" -install_name @rpath/libfirmware.dylib \
  -o ../resources/example_binaries/libfirmware.dylib "$object"
rm "$object"
