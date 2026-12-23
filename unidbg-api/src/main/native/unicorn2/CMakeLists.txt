cmake_minimum_required(VERSION 3.13)
project(unicorn_jni C)

find_package(JNI REQUIRED)

set(UNICORN_HOME "/build/unicorn" CACHE PATH "Path to unicorn source tree")
set(UNICORN_BUILD "${UNICORN_HOME}/build" CACHE PATH "Path to unicorn build tree")

add_library(unicorn SHARED
    unicorn.c
    sample_arm.c
    sample_arm64.c
)

target_include_directories(unicorn PRIVATE
    ${UNICORN_HOME}/include
    ${JNI_INCLUDE_DIRS}
)

target_compile_options(unicorn PRIVATE -O3 -DNDEBUG)

# Only the JNI entry points are exported, the sections they do not reach are dropped (libunicorn.a is built with
# function sections for that) and the symbol table is stripped
target_link_options(unicorn PRIVATE -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/exports.map -Wl,--gc-sections -s)

target_link_libraries(unicorn PRIVATE
    ${UNICORN_BUILD}/libunicorn.a
)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_link_libraries(unicorn PRIVATE rt)
endif()
