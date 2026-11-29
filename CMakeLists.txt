cmake_minimum_required(VERSION 3.15)
project(SuperSerpent
    VERSION 1.0
    LANGUAGES C CXX
)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# Project options
option(ENC_ONLY_MODE "Build without FUSE support (file encryption and volume creation only)" OFF)
option(USING_LIBFUSE_V3 "Link against libfuse 3.17 instead of 2.9.9" OFF)

# These must be visible before any libc/FUSE header is included.
add_compile_definitions(_FILE_OFFSET_BITS=64 FUSE_USE_VERSION=31)

if(ENC_ONLY_MODE)
    add_compile_definitions(ENC_ONLY_MODE)
endif()
if(USING_LIBFUSE_V3)
    add_compile_definitions(USING_LIBFUSE_V3)
endif()

add_compile_definitions(SUPERSERPENT_VERSION="${PROJECT_VERSION}")

set(CRYPTO_DIR "${CMAKE_SOURCE_DIR}/crypto")
set(SRC_DIR "${CMAKE_SOURCE_DIR}/src")
set(VENDOR_DIR "${CMAKE_SOURCE_DIR}/vendor")

# ---- Vendored crypto static libraries ----
# Whirlpool and Serpent are vendored from VeraCrypt/Botan and keep
# their own same-directory includes; each directory is exposed below.

add_library(sloth_whirlpool STATIC
    ${CRYPTO_DIR}/whirlpool/Whirlpool.c
)
target_include_directories(sloth_whirlpool PUBLIC ${CRYPTO_DIR}/whirlpool)

add_library(sloth_serpent STATIC
    ${CRYPTO_DIR}/serpent/SerpentFast.c
    ${CRYPTO_DIR}/serpent/SerpentFast_simd.cpp
)
target_include_directories(sloth_serpent PUBLIC ${CRYPTO_DIR}/serpent)

add_library(sloth_pbkdf2 STATIC ${CRYPTO_DIR}/pbkdf2.c)
target_include_directories(sloth_pbkdf2 PUBLIC ${CRYPTO_DIR} ${CRYPTO_DIR}/whirlpool ${SRC_DIR})
target_link_libraries(sloth_pbkdf2 PUBLIC sloth_whirlpool)

add_library(sloth_rand STATIC ${CRYPTO_DIR}/rand/rand.c)
target_include_directories(sloth_rand PUBLIC ${CRYPTO_DIR} ${CRYPTO_DIR}/rand ${SRC_DIR})

# ---- Application sources ----
set(APP_SOURCES
    ${CRYPTO_DIR}/utils.c
    ${CRYPTO_DIR}/modes.c
    ${SRC_DIR}/file_crypt.c
    ${SRC_DIR}/volume.c
    ${SRC_DIR}/selftest.c
    ${SRC_DIR}/bench.c
    ${SRC_DIR}/cli.c
    ${SRC_DIR}/main.c
)

# Linux-only: dm-crypt mounting and the two FUSE frontends.
if(UNIX AND NOT ENC_ONLY_MODE)
    list(APPEND APP_SOURCES
        ${SRC_DIR}/mount.c
        ${SRC_DIR}/fuse_encfs.c
        ${SRC_DIR}/fuse_vcvol.c
    )
endif()

add_executable(superserpent ${APP_SOURCES})

target_include_directories(superserpent PRIVATE
    ${SRC_DIR}
    ${CRYPTO_DIR}
    ${CRYPTO_DIR}/rand
    ${VENDOR_DIR}
)

target_link_libraries(superserpent PRIVATE
    sloth_rand
    sloth_pbkdf2
    sloth_serpent
)

# ---- Platform settings ----
if(WIN32)
    add_compile_options("/utf-8")
    target_compile_options(superserpent PRIVATE "/MT")
    target_link_libraries(superserpent PRIVATE advapi32)
else()
    find_package(Threads REQUIRED)
    target_link_libraries(superserpent PRIVATE Threads::Threads)

    # Pick a statically linked libfuse: musl build for Alpine, glibc otherwise.
    include(CheckSymbolExists)
    set(CMAKE_REQUIRED_DEFINITIONS -dM)
    check_symbol_exists(__MUSL__ "" HAVE_MUSL)
    unset(CMAKE_REQUIRED_DEFINITIONS)

    execute_process(
        COMMAND grep -q "ID=alpine" /etc/os-release 2>/dev/null
        RESULT_VARIABLE IS_ALPINE
    )

    if(IS_ALPINE EQUAL 0 OR HAVE_MUSL)
        message(STATUS "Detected musl libc, enabling static linking")
        set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -static")
        set(LIBC_TAG "musl")
    else()
        message(STATUS "Detected glibc, keeping dynamic linking")
        set(LIBC_TAG "glibc")
    endif()

    if(NOT ENC_ONLY_MODE)
        if(USING_LIBFUSE_V3)
            set(FUSE_LIB_NAME "libfuse317_${LIBC_TAG}.a")
        else()
            set(FUSE_LIB_NAME "libfuse299_${LIBC_TAG}.a")
        endif()
        target_link_libraries(superserpent PRIVATE ${VENDOR_DIR}/libs/${FUSE_LIB_NAME})
        message(STATUS "Linking static FUSE library: ${FUSE_LIB_NAME}")
    endif()
endif()

set_target_properties(superserpent PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)
