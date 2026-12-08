cmake_minimum_required(VERSION 3.22.1)
project("limitless_nfc" C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# ShadowHook (Prefab，来自 com.bytedance.android:shadowhook)
find_package(shadowhook REQUIRED CONFIG)

add_library(limitless_nci SHARED
        bridge.c
        elf_lookup.c
        tlv_engine.c
)

target_compile_options(limitless_nci PRIVATE -Wall -Wextra)

target_link_libraries(limitless_nci
        shadowhook::shadowhook
        log
)
