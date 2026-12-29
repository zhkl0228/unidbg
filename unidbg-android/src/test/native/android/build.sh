#!/usr/bin/env bash
set -e

# ndk-build deletes what the former one installed, so each installs to a directory of its own
build() {
  $NDK_HOME/ndk-build NDK_PROJECT_PATH=. APP_BUILD_SCRIPT=./$1 NDK_APPLICATION_MK=./$2 NDK_LIBS_OUT=./obj/libs
  cp -r obj/libs/. libs/
}

build Android.mk Application.mk
build signal.mk sdk19.mk
build library.mk Application.mk
build blocking_io.mk sdk19.mk
build signals.mk sdk19.mk
build timers.mk sdk19.mk
build files.mk sdk19.mk
build plt_only.mk sdk19.mk
build relocations.mk sdk19.mk
build relative_relocations.mk sdk19.mk
build segments.mk sdk19.mk
build symbols.mk sdk19.mk
build init_order.mk sdk19.mk
build jni_functions.mk sdk19.mk
build dns.mk sdk19.mk
build udp.mk sdk19.mk
build programs.mk sdk19.mk
build processes.mk sdk19.mk
build filesystem.mk sdk19.mk
build links.mk sdk19.mk
build dynamic_libraries.mk sdk19.mk
build process_calls.mk sdk19.mk
build file_calls.mk sdk19.mk
build file_memory.mk sdk19.mk
build file_events.mk sdk19.mk
build fifos.mk sdk19.mk
build faults.mk sdk19.mk
build system_properties.mk sdk19.mk
build event_files.mk sdk19.mk
build futexes.mk sdk19.mk
build sockets.mk sdk19.mk
build local_sockets.mk sdk19.mk
build network.mk sdk19.mk
build seccomp.mk sdk19.mk
build thread_stacks.mk sdk19.mk
build stream_io.mk sdk19.mk
build preemption.mk sdk19.mk
build cpu_features.mk sdk19.mk
build memory_map.mk sdk19.mk
build app.mk sdk19.mk
build static_program.mk sdk33_static.mk
build installed_app.mk sdk19.mk
build thread_locals.mk sdk29.mk
build android16.mk sdk33.mk
build namespaces.mk sdk33.mk
build linker.mk sdk33.mk
build frida_target.mk sdk33.mk
