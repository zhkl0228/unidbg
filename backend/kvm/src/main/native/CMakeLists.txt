cmake_minimum_required(VERSION 2.8.12)
project(kvm C ASM)

find_package(JNI REQUIRED)

add_library(kvm SHARED kvm.c vectors.S)

target_include_directories(kvm PRIVATE
    ${CMAKE_SOURCE_DIR}/linux-headers
    ${JNI_INCLUDE_DIRS}
)

# Only the JNI entry points are exported, and the symbol table is stripped
target_compile_options(kvm PRIVATE -std=gnu99 -O2 -fvisibility=hidden)
set_target_properties(kvm PROPERTIES LINK_FLAGS "-s")
