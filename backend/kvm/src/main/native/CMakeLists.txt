cmake_minimum_required(VERSION 2.8.12)
project(kvm C ASM)

find_package(JNI REQUIRED)

add_library(kvm SHARED vectors.S undefined.c optional.c kvm.c optional_float.c)

# What the guest runs at EL1, see optional.c: no register of the floating point unit, and no call or data out of its section.
# vectors.S comes first, for the vectors to be at its start
set_source_files_properties(undefined.c optional.c PROPERTIES COMPILE_FLAGS
    "-mgeneral-regs-only -fno-stack-protector -fno-jump-tables -fno-tree-loop-distribute-patterns")

target_include_directories(kvm PRIVATE
    ${CMAKE_SOURCE_DIR}/linux-headers
    ${JNI_INCLUDE_DIRS}
)

# Only the JNI entry points are exported, and the symbol table is stripped
target_compile_options(kvm PRIVATE -std=gnu99 -O2 -fvisibility=hidden)
set_target_properties(kvm PROPERTIES LINK_FLAGS "-s")
