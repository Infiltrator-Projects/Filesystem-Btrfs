# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.20)
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" FILESYSTEM_VERSION LIMIT_COUNT 1)
project(FilesystemBtrfs VERSION ${FILESYSTEM_VERSION} LANGUAGES C)
include(CTest)
include(FetchContent)
find_package(OpenSSL REQUIRED)
find_package(ZLIB REQUIRED)
find_library(BTRFS_LZO_ENCODER NAMES lzo2 REQUIRED)
find_library(BTRFS_ZSTD_ENCODER NAMES zstd REQUIRED)
find_path(BTRFS_LZO_INCLUDE NAMES lzo/lzo1x.h REQUIRED)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(INFILTRATR_COMMON_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(INFILTRATR_COMMON_BUILD_SHARED OFF CACHE BOOL "" FORCE)
FetchContent_Declare(infiltratr_common
  GIT_REPOSITORY https://github.com/Infiltrator-Projects/Libraries.git
  GIT_TAG d86d4861c71677421f9e2ce2eb9899d02f3164ed)
FetchContent_Declare(btrfs_zstd
  GIT_REPOSITORY https://github.com/facebook/zstd.git
  GIT_TAG f8745da6ff1ad1e7bab384bd1f9d742439278e99
  SOURCE_SUBDIR decoder-source-only)
FetchContent_MakeAvailable(infiltratr_common btrfs_zstd)
# The pinned decoder has an uninitialized blockProperties_t declaration
# in ZSTD_decompressFrame. Initialize its output storage explicitly rather
# than suppressing GCC's diagnostics in either the firmware or hosted build.
# Apply the small source correction only to the fetched build dependency.
set(BTRFS_ZSTD_DECODER "${btrfs_zstd_SOURCE_DIR}/lib/decompress/zstd_decompress.c")
file(READ "${BTRFS_ZSTD_DECODER}" BTRFS_ZSTD_CODE)
if(BTRFS_ZSTD_CODE MATCHES "blockProperties_t blockProperties;")
  string(REPLACE "blockProperties_t blockProperties;"
    "blockProperties_t blockProperties = {0};" BTRFS_ZSTD_CODE "${BTRFS_ZSTD_CODE}")
  file(WRITE "${BTRFS_ZSTD_DECODER}" "${BTRFS_ZSTD_CODE}")
elseif(NOT BTRFS_ZSTD_CODE MATCHES "blockProperties_t blockProperties =")
  message(FATAL_ERROR "Pinned Zstandard decoder no longer matches the audited initialization fix")
endif()
# The encoded block length cannot exceed the Zstandard block limit.
# Check it before the inlined raw copy as well as checking the input
# remainder. This also bounds GCC's size analysis in freestanding builds.
set(BTRFS_BLOCK_SIZE_CHECK "RETURN_ERROR_IF(cBlockSize > ZSTD_BLOCKSIZE_MAX, corruption_detected, \"\");")
set(BTRFS_BLOCK_SIZE_ANCHOR "size_t const cBlockSize = ZSTD_getcBlockSize(ip, remainingSrcSize, &blockProperties);\n        if (ZSTD_isError(cBlockSize)) return cBlockSize;")
string(FIND "${BTRFS_ZSTD_CODE}" "${BTRFS_BLOCK_SIZE_CHECK}" BTRFS_GUARD)
if(BTRFS_GUARD EQUAL -1)
  string(FIND "${BTRFS_ZSTD_CODE}" "${BTRFS_BLOCK_SIZE_ANCHOR}" BTRFS_ANCHOR)
  if(BTRFS_ANCHOR EQUAL -1)
    message(FATAL_ERROR "Missing pinned Zstandard block validation site")
  endif()
  string(REPLACE "${BTRFS_BLOCK_SIZE_ANCHOR}" "${BTRFS_BLOCK_SIZE_ANCHOR}\n        ${BTRFS_BLOCK_SIZE_CHECK}"
    BTRFS_ZSTD_CODE "${BTRFS_ZSTD_CODE}")
  file(WRITE "${BTRFS_ZSTD_DECODER}" "${BTRFS_ZSTD_CODE}")
endif()
set_property(DIRECTORY "${infiltratr_common_SOURCE_DIR}" PROPERTY EXCLUDE_FROM_ALL TRUE)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/version.h"
  "#define LD_VERSION \"${PROJECT_VERSION}\"\n")

# Compile the same bounded on-disk reader in both execution profiles. The
# child build excludes hosted linker, instrumentation and startup objects.
set(BTRFS_FIRMWARE_ELF "${CMAKE_CURRENT_BINARY_DIR}/firmware/BTRFS.so")
add_custom_command(OUTPUT "${BTRFS_FIRMWARE_ELF}"
  COMMAND "${CMAKE_COMMAND}" -S "${CMAKE_CURRENT_SOURCE_DIR}/module/firmware"
    "-DZSTD_SOURCE_DIR=${btrfs_zstd_SOURCE_DIR}"
    -B "${CMAKE_CURRENT_BINARY_DIR}/firmware" -DCMAKE_BUILD_TYPE=Release
    "-DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}" "-DCOMMON_INCLUDE_DIR=${infiltratr_common_SOURCE_DIR}/include"
  COMMAND "${CMAKE_COMMAND}" --build "${CMAKE_CURRENT_BINARY_DIR}/firmware"
  DEPENDS module/firmware/CMakeLists.txt module/firmware/runtime.c module/btrfs_v2_probe.c
    "${BTRFS_ZSTD_DECODER}"
    native/btrfs_leaf.h native/btrfs_zstd.c native/btrfs_reader.c native/btrfs_reader.h native/btrfs_inflate.h native/btrfs_lzo.h native/btrfs_sha256.h native/btrfs_blake2.h native/btrfs_checksum.c
    "${infiltratr_common_SOURCE_DIR}/include/infiltratr/filesystem_module_v2.h"
  VERBATIM)
add_custom_target(btrfs-firmware DEPENDS "${BTRFS_FIRMWARE_ELF}")
add_library(btrfs-driver SHARED native/btrfs_zstd.c native/btrfs_reader.c native/btrfs_checksum.c module/btrfs_v2_probe.c)
add_dependencies(btrfs-driver btrfs-firmware)
# Carry the full upstream licence in the distributed ELF itself so the
# two-file installer contract remains identical for CMake and native RUN.
set_property(TARGET btrfs-driver APPEND PROPERTY LINK_DEPENDS
  "${BTRFS_FIRMWARE_ELF}" "${btrfs_zstd_SOURCE_DIR}/LICENSE")
add_custom_command(TARGET btrfs-driver POST_BUILD
  COMMAND "${CMAKE_OBJCOPY}" --add-section ".infiltrator_boot=${BTRFS_FIRMWARE_ELF}"
    --set-section-flags .infiltrator_boot=readonly
    --add-section ".infiltrator_license_zstd=${btrfs_zstd_SOURCE_DIR}/LICENSE"
    --set-section-flags .infiltrator_license_zstd=readonly
    "$<TARGET_FILE:btrfs-driver>" VERBATIM)
set_target_properties(btrfs-driver PROPERTIES
  PREFIX "" OUTPUT_NAME "BTRFS" SUFFIX ".so"
  C_VISIBILITY_PRESET hidden)
target_compile_definitions(btrfs-driver PRIVATE _GNU_SOURCE _FILE_OFFSET_BITS=64)
target_compile_options(btrfs-driver PRIVATE
  -Wall -Wextra -Wpedantic -Werror -ffunction-sections -fdata-sections)
target_link_options(btrfs-driver PRIVATE
  -Wl,-z,defs -Wl,--gc-sections
  "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/module/v2-only.map")
target_include_directories(btrfs-driver PRIVATE
  "${btrfs_zstd_SOURCE_DIR}/build/single_file_libs" "${btrfs_zstd_SOURCE_DIR}/lib"
  "${CMAKE_CURRENT_SOURCE_DIR}/native"
  "${infiltratr_common_SOURCE_DIR}/include")
target_include_directories(btrfs-driver PRIVATE "${BTRFS_LZO_INCLUDE}")
target_link_libraries(btrfs-driver PRIVATE InfiltratrCommon::Common OpenSSL::Crypto
  ZLIB::ZLIB "${BTRFS_LZO_ENCODER}" "${BTRFS_ZSTD_ENCODER}")

if(BUILD_TESTING)
  add_executable(btrfs-readonly-media tests/test_readonly_media.c)
  target_include_directories(btrfs-readonly-media PRIVATE "${infiltratr_common_SOURCE_DIR}/include")
  target_compile_options(btrfs-readonly-media PRIVATE -Wall -Wextra -Wpedantic -Werror)
  target_link_libraries(btrfs-readonly-media PRIVATE ${CMAKE_DL_LIBS})
  add_test(NAME btrfs-carrier-and-firmware-real-media
    COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/readonly_media.sh"
      "$<TARGET_FILE:btrfs-readonly-media>" "$<TARGET_FILE:btrfs-driver>" "${BTRFS_FIRMWARE_ELF}")
  add_executable(btrfs-native-format-test tests/test_format.c)
  target_include_directories(btrfs-native-format-test PRIVATE "${infiltratr_common_SOURCE_DIR}/include")
  target_link_libraries(btrfs-native-format-test PRIVATE ${CMAKE_DL_LIBS})
  target_compile_options(btrfs-native-format-test PRIVATE -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME btrfs-native-format COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/tests/format_media.sh" "$<TARGET_FILE:btrfs-native-format-test>" "$<TARGET_FILE:btrfs-driver>")
  add_executable(btrfs-module-test tests/test_module.c)
  target_include_directories(btrfs-module-test PRIVATE
    "${infiltratr_common_SOURCE_DIR}/include")
  target_link_libraries(btrfs-module-test PRIVATE
    btrfs-driver InfiltratrCommon::Common)
  add_test(NAME btrfs-module-interface COMMAND btrfs-module-test)

  add_executable(btrfs-v2-probe-test tests/test_btrfs_v2_probe.c)
  target_include_directories(btrfs-v2-probe-test PRIVATE
    "${infiltratr_common_SOURCE_DIR}/include")
  target_link_libraries(btrfs-v2-probe-test PRIVATE
    btrfs-driver InfiltratrCommon::Common)
  target_compile_options(btrfs-v2-probe-test PRIVATE
    -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME btrfs-common-v2-probe COMMAND btrfs-v2-probe-test)

  add_test(NAME btrfs-v2-only-dynamic-export
    COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_v2_exports.sh"
      "$<TARGET_FILE:btrfs-driver>")
  # Only the production V2 descriptor, in-memory probe and export check
  # run during native installation; CI retains all real-media regressions.
  set_tests_properties(btrfs-module-interface btrfs-common-v2-probe
    btrfs-v2-only-dynamic-export PROPERTIES LABELS "install-smoke" TIMEOUT 30)
  add_executable(btrfs-native-corruption-test
    tests/test_btrfs_native_corruption.c)
  target_include_directories(btrfs-native-corruption-test PRIVATE
    "${infiltratr_common_SOURCE_DIR}/include")
  target_compile_options(btrfs-native-corruption-test PRIVATE
    -Wall -Wextra -Wpedantic -Werror)
  target_link_libraries(btrfs-native-corruption-test PRIVATE
    btrfs-driver InfiltratrCommon::Common)
  add_test(NAME btrfs-damaged-media-fail-closed
    COMMAND btrfs-native-corruption-test)
  # Test the very same native directory decoder compiled into both V2
  # providers. The real-image Common V2 tests above remain mandatory.
  add_executable(btrfs-duplicate-directory-test
    tests/test_btrfs_duplicate_directory.c
    native/btrfs_checksum.c native/btrfs_zstd.c)
  target_include_directories(btrfs-duplicate-directory-test PRIVATE
    "${btrfs_zstd_SOURCE_DIR}/build/single_file_libs" "${btrfs_zstd_SOURCE_DIR}/lib"
    "${CMAKE_CURRENT_SOURCE_DIR}/native"
    "${infiltratr_common_SOURCE_DIR}/include")
  target_include_directories(btrfs-duplicate-directory-test PRIVATE "${BTRFS_LZO_INCLUDE}")
  target_link_libraries(btrfs-duplicate-directory-test PRIVATE ZLIB::ZLIB
    "${BTRFS_LZO_ENCODER}" "${BTRFS_ZSTD_ENCODER}")
  target_compile_options(btrfs-duplicate-directory-test PRIVATE
    -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME btrfs-v2-duplicate-directory-corruption
    COMMAND btrfs-duplicate-directory-test)
endif()
install(TARGETS btrfs-driver LIBRARY DESTINATION /System/Filesystems)
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/docs/Btrfs.pdf"
  DESTINATION /System/Resources/Documentation
  RENAME Filesystem-Btrfs.pdf)
