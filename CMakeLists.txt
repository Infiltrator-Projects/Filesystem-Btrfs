# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.20)
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" FILESYSTEM_VERSION LIMIT_COUNT 1)
project(FilesystemBtrfs VERSION ${FILESYSTEM_VERSION} LANGUAGES C)
include(CTest)
include(FetchContent)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
FetchContent_Declare(infiltratr_common
  SOURCE_SUBDIR headers-only
  GIT_REPOSITORY https://github.com/Infiltrator-Projects/Libraries.git
  GIT_TAG 2ae380271b60df3b68f12fec36ec495ef4c0abb9)
FetchContent_MakeAvailable(infiltratr_common)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/version.h"
  "#define LD_VERSION \"${PROJECT_VERSION}\"\n")

# One self-contained ELF. Both consumers use the same descriptor and code.
add_library(btrfs-driver SHARED native/btrfs_compress.c native/btrfs_zstd.c
  native/btrfs_reader.c native/btrfs_checksum.c module/btrfs_v2_probe.c module/runtime.c)
# Keep compiler-emitted memory calls resolvable after LTO.
set_source_files_properties(module/runtime.c PROPERTIES COMPILE_OPTIONS "-fno-lto")
set_target_properties(btrfs-driver PROPERTIES
  NO_SONAME TRUE PREFIX "" OUTPUT_NAME "BTRFS" SUFFIX ".so"
  C_VISIBILITY_PRESET hidden)
target_compile_definitions(btrfs-driver PRIVATE _GNU_SOURCE _FILE_OFFSET_BITS=64)
target_compile_options(btrfs-driver PRIVATE
  -Wall -Wextra -Wpedantic -Werror -ffreestanding -fno-builtin -fno-stack-protector
  -mno-red-zone -fcf-protection=none -mgeneral-regs-only -fno-tree-loop-distribute-patterns
  -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -ffunction-sections -fdata-sections)
target_link_options(btrfs-driver PRIVATE
  -ffreestanding -fno-builtin -mno-red-zone -mgeneral-regs-only -fcf-protection=none -fno-stack-protector -fno-tree-loop-distribute-patterns
  -nostdlib -Wl,-z,nopack-relative-relocs,-z,max-page-size=4096,-Bsymbolic,-z,defs,-z,noexecstack,-z,relro,-z,now,--gc-sections
  "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/module/v2-only.map")
target_include_directories(btrfs-driver PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/native"
  "${infiltratr_common_SOURCE_DIR}/include")

if(BUILD_TESTING)
  add_executable(btrfs-readonly-media tests/test_readonly_media.c)
  target_include_directories(btrfs-readonly-media PRIVATE "${infiltratr_common_SOURCE_DIR}/include")
  target_compile_options(btrfs-readonly-media PRIVATE -Wall -Wextra -Wpedantic -Werror)
  target_link_libraries(btrfs-readonly-media PRIVATE ${CMAKE_DL_LIBS})
  add_test(NAME btrfs-single-driver-real-media
    COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/readonly_media.sh"
      "$<TARGET_FILE:btrfs-readonly-media>" "$<TARGET_FILE:btrfs-driver>")
  add_executable(btrfs-native-format-test tests/test_format.c)
  target_include_directories(btrfs-native-format-test PRIVATE "${infiltratr_common_SOURCE_DIR}/include")
  target_link_libraries(btrfs-native-format-test PRIVATE ${CMAKE_DL_LIBS})
  target_compile_options(btrfs-native-format-test PRIVATE -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME btrfs-native-format COMMAND sh "${CMAKE_CURRENT_SOURCE_DIR}/tests/format_media.sh" "$<TARGET_FILE:btrfs-native-format-test>" "$<TARGET_FILE:btrfs-driver>")
  add_executable(btrfs-module-test tests/test_module.c)
  target_include_directories(btrfs-module-test PRIVATE
    "${infiltratr_common_SOURCE_DIR}/include")
  target_link_libraries(btrfs-module-test PRIVATE
    btrfs-driver)
  add_test(NAME btrfs-module-interface COMMAND btrfs-module-test)

  add_executable(btrfs-v2-probe-test tests/test_btrfs_v2_probe.c)
  target_include_directories(btrfs-v2-probe-test PRIVATE
    "${infiltratr_common_SOURCE_DIR}/include")
  target_link_libraries(btrfs-v2-probe-test PRIVATE
    btrfs-driver)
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
    btrfs-driver)
  add_test(NAME btrfs-damaged-media-fail-closed
    COMMAND btrfs-native-corruption-test)
  # Test the very same native directory decoder compiled into both V2
  # providers. The real-image Common V2 tests above remain mandatory.
  add_executable(btrfs-reservation-test tests/test_btrfs_reservations.c
    native/btrfs_checksum.c native/btrfs_zstd.c native/btrfs_compress.c)
  target_include_directories(btrfs-reservation-test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/native"
    "${infiltratr_common_SOURCE_DIR}/include")
  target_compile_options(btrfs-reservation-test PRIVATE -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME btrfs-super-stripe-placement COMMAND btrfs-reservation-test)
  add_executable(btrfs-duplicate-directory-test
    tests/test_btrfs_duplicate_directory.c
    native/btrfs_checksum.c native/btrfs_zstd.c native/btrfs_compress.c)
  target_include_directories(btrfs-duplicate-directory-test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/native"
    "${infiltratr_common_SOURCE_DIR}/include")
  target_compile_options(btrfs-duplicate-directory-test PRIVATE
    -Wall -Wextra -Wpedantic -Werror)
  add_test(NAME btrfs-v2-duplicate-directory-corruption
    COMMAND btrfs-duplicate-directory-test)
endif()
install(FILES "$<TARGET_FILE:btrfs-driver>" DESTINATION /System/Libraries/Filesystems RENAME "Btrfs.so")
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/docs/Btrfs.pdf"
  DESTINATION /System/Resources/Manuals/Filesystems RENAME "Btrfs.pdf")
