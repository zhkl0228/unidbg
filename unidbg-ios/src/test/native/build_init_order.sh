#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
OUT=../resources/example_binaries
ABSENT=$(mktemp -d)
trap 'rm -rf "$ABSENT"' EXIT
mkdir -p $OUT/init_order/inner
build() { # FILE FLAG...
  xcrun -sdk "${SDK:-iphoneos}" clang -target "${TARGET:-arm64-apple-ios12.0}" -O1 -fobjc-arc -framework Foundation -o "$1" "${@:2}"
}
dylib() { # FILE FLAG...
  build "$1" -dynamiclib -install_name @rpath/"$(basename "$1")" "${@:2}"
}
echo 'void init_order_absent(void) {}' > "$ABSENT/absent.c"
dylib "$ABSENT/libinit_order_absent.dylib" "$ABSENT/absent.c"
dylib $OUT/init_order/libinit_order_needed.dylib init_order.m -DNEEDED -Wl,-U,_init_order_missing
dylib $OUT/init_order/inner/libinit_order_inner.dylib init_order.m -DINNER -L$OUT/init_order -linit_order_needed
dylib $OUT/init_order/libinit_order_upward.dylib init_order.m -DUPWARD -L$OUT/init_order -linit_order_needed \
  -Wl,-upward_library,$OUT/init_order/inner/libinit_order_inner.dylib -Wl,-rpath,@loader_path/inner
MAIN=(init_order.m -L$OUT/init_order -linit_order_needed -Wl,-upward_library,$OUT/init_order/libinit_order_upward.dylib
  -Wl,-weak_library,"$ABSENT/libinit_order_absent.dylib")
dylib $OUT/libinit_order.dylib "${MAIN[@]}" -Wl,-rpath,@loader_path/init_order
build $OUT/init_order/init_order "${MAIN[@]}" -DPROGRAM -Wl,-rpath,@executable_path/Frameworks
dylib $OUT/libinit_order_unbound.dylib init_order.m -DUNBOUND -Wl,-U,_init_order_nowhere
