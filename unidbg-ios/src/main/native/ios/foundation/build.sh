#!/usr/bin/env bash
# Builds what the frameworks of 64-bit code have on top of those of iOS 7.1
set -e
cd "$(dirname "$0")"

flags=(-target arm64-apple-ios12.0 -O2 -Wno-deprecated-declarations -Wno-unguarded-availability-new)
# What the headers say of initializers, and of class properties that are looked up in a table
flags+=(-Wno-objc-designated-initializers -Wno-objc-property-implementation -Wno-incomplete-implementation -Wno-missing-noescape)
flags+=(-Wno-atomic-property-with-user-defined-accessor -Wno-objc-protocol-method-implementation)
objects=$(mktemp -d)
trap 'rm -rf "$objects"' EXIT

# Whole classes have automatic reference counting, what is added to old ones does not
for name in accept_language activities descriptions item_providers json_reading units formatters metrics; do
  xcrun -sdk iphoneos clang "${flags[@]}" -fobjc-arc -c -o "$objects/$name.o" "$name.m"
done

# NAME SOURCE FRAMEWORK LIBRARY
function build() {
  local output=../../../resources/ios/override/usr/lib/"$1"
  xcrun -sdk iphoneos clang "${flags[@]}" -dynamiclib -Wl,-not_for_dyld_shared_cache "-Wl,-upward_framework,$3" "${@:4}" -lobjc \
    -install_name /usr/lib/"$1" -o "$output" "$2"
  xcrun strip -x "$output"
}

build libcorefoundation_additions.dylib core_foundation.m CoreFoundation constants.c
build libfoundation_additions.dylib foundation.m Foundation foundation_constants.c session.m dates.m files.m json.m collections.m operations.m data.m urls.m regular_expressions.m more.m "$objects"/*.o -framework CoreFoundation -framework CFNetwork -licucore
build libsecurity_additions.dylib security.m Security security_keys.m secure_transport.m tls_records.c shared_credentials.m -framework Foundation -framework CoreFoundation
