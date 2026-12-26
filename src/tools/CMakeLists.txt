# Userspace tools for Tosya (viola + uidbench + tosya-sync), cross-compiled for
# arm64 Android or built on host for unit tests and build-time package verification.
cmake_minimum_required(VERSION 3.22)
project(tosya_tools C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(TOSYA_REPO_ROOT
  "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
get_filename_component(TOSYA_INCLUDE_DIR
  "${CMAKE_CURRENT_SOURCE_DIR}/../include" ABSOLUTE)
set(VIOLA_SHARED_DIR "${TOSYA_REPO_ROOT}/shared/viola")
set(VIOLA_BUILD_DIR "${TOSYA_REPO_ROOT}/build/viola" CACHE PATH
    "Prepared Viola public build context")
option(TOSYA_REQUIRE_VIOLA
    "Require a prepared Viola build context and embed ELF identity notes" OFF)

if(EXISTS "${VIOLA_BUILD_DIR}/viola_build.h")
  set(TOSYA_VIOLA_AVAILABLE TRUE)
elseif(TOSYA_REQUIRE_VIOLA)
  message(FATAL_ERROR
    "Missing ${VIOLA_BUILD_DIR}/viola_build.h; run scripts/viola.py prepare first")
else()
  set(TOSYA_VIOLA_AVAILABLE FALSE)
endif()

include("${TOSYA_REPO_ROOT}/cmake/ClangTidy.cmake")

function(tosya_embed_viola_identity target role)
  if(NOT TOSYA_VIOLA_AVAILABLE)
    return()
  endif()
  target_sources(${target} PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/viola/identity.c")
  target_include_directories(${target} PRIVATE
    "${VIOLA_SHARED_DIR}" "${VIOLA_BUILD_DIR}")
  target_compile_definitions(${target} PRIVATE
    TOSYA_HAS_VIOLA_BUILD=1
    VIOLA_IMAGE_ROLE=${role}
    VIOLA_IMAGE_ABI=1)
endfunction()

add_executable(uidbench uidbench.c)
target_compile_definitions(uidbench PRIVATE _GNU_SOURCE)
target_compile_options(uidbench PRIVATE -Wall -Wextra)
tosya_enable_clang_tidy(uidbench C)
if(ANDROID)
  target_compile_options(uidbench PRIVATE -O2 -fPIE)
  target_link_options(uidbench PRIVATE -pie -Wl,-z,max-page-size=16384)
else()
  target_link_libraries(uidbench PRIVATE m)
endif()

if(TOSYA_VIOLA_AVAILABLE)
  add_library(viola_crypto STATIC
    "${VIOLA_SHARED_DIR}/viola.c"
    "${VIOLA_SHARED_DIR}/viola_libecc.c")
  target_include_directories(viola_crypto
    PUBLIC "${VIOLA_SHARED_DIR}" "${VIOLA_BUILD_DIR}"
    PRIVATE "${VIOLA_SHARED_DIR}/vendor/libecc/include")
  target_compile_options(viola_crypto PRIVATE
    -Os -ffunction-sections -fdata-sections)
  if(ANDROID)
    target_compile_options(viola_crypto PRIVATE
      -O2 -flto -fPIE -fno-unwind-tables -fno-asynchronous-unwind-tables)
  endif()
endif()

add_library(tosya_sync_core STATIC
  tosya-sync/json.cpp
  tosya-sync/log.cpp
  tosya-sync/netlink.cpp
  tosya-sync/packages.cpp
  tosya-sync/paths.cpp
  tosya-sync/rules.cpp
  tosya-sync/syncer.cpp
  tosya-sync/viola_guard.cpp
  tosya-sync/watcher.cpp
  tosya-sync/xml_abx.cpp)
target_include_directories(tosya_sync_core PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/tosya-sync"
  "${TOSYA_INCLUDE_DIR}")
if(TOSYA_VIOLA_AVAILABLE)
  target_link_libraries(tosya_sync_core PUBLIC viola_crypto)
  target_compile_definitions(tosya_sync_core PUBLIC TOSYA_HAS_VIOLA_BUILD=1)
endif()
target_compile_options(tosya_sync_core PRIVATE
  -Wall -Wextra -fno-exceptions -fno-rtti)
tosya_enable_clang_tidy(tosya_sync_core CXX)

add_executable(tosya-sync tosya-sync/main.cpp)
target_link_libraries(tosya-sync PRIVATE tosya_sync_core)
target_compile_options(tosya-sync PRIVATE
  -Wall -Wextra $<$<COMPILE_LANGUAGE:CXX>:-fno-exceptions;-fno-rtti>)
tosya_enable_clang_tidy(tosya-sync CXX)
tosya_embed_viola_identity(tosya-sync 3)
if(ANDROID)
  if(ANDROID_STL STREQUAL "c++_shared")
    message(FATAL_ERROR "Tosya tools require c++_static")
  endif()
  target_compile_options(tosya_sync_core PRIVATE
    -O2 -flto -fPIE -fno-unwind-tables -fno-asynchronous-unwind-tables)
  target_compile_options(tosya-sync PRIVATE
    -O2 -flto -fPIE -fno-unwind-tables -fno-asynchronous-unwind-tables)
  target_link_options(tosya-sync PRIVATE
    -pie -flto -Wl,--lto-O2 -Wl,--gc-sections -Wl,-z,max-page-size=16384)
endif()

if(TOSYA_VIOLA_AVAILABLE)
  if(NOT ANDROID)
    add_executable(viola-host viola/host_verify.c)
    target_link_libraries(viola-host PRIVATE viola_crypto)
  endif()

  if(ANDROID OR CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_library(viola_lkmloader STATIC
      "${VIOLA_SHARED_DIR}/vendor/lkmloader/src/loader.cpp"
      "${VIOLA_SHARED_DIR}/vendor/lkmloader/src/vermagic.cpp")
    target_include_directories(viola_lkmloader PRIVATE
      "${VIOLA_SHARED_DIR}")
    set_source_files_properties(
      "${VIOLA_SHARED_DIR}/vendor/lkmloader/src/loader.cpp" PROPERTIES
      COMPILE_DEFINITIONS "syscall=viola_lkm_syscall")
    target_compile_features(viola_lkmloader PRIVATE cxx_std_17)
    target_compile_options(viola_lkmloader PRIVATE
      -Os -Wall -Wextra -Werror -fno-exceptions -fno-rtti
      -ffunction-sections -fdata-sections)

    add_library(viola_module_loader STATIC
      viola/module_loader.cpp)
    target_include_directories(viola_module_loader PRIVATE
      "${VIOLA_SHARED_DIR}")
    target_link_libraries(viola_module_loader PRIVATE viola_lkmloader)
    target_compile_features(viola_module_loader PRIVATE cxx_std_17)
    target_compile_options(viola_module_loader PRIVATE
      -Os -Wall -Wextra -Werror -fno-exceptions -fno-rtti
      -ffunction-sections -fdata-sections)
    tosya_enable_clang_tidy(viola_module_loader CXX)

    add_executable(viola viola/main.c)
    target_compile_definitions(viola PRIVATE _GNU_SOURCE)
    target_include_directories(viola PRIVATE
      "${TOSYA_INCLUDE_DIR}" "${VIOLA_SHARED_DIR}" "${VIOLA_BUILD_DIR}")
    target_link_libraries(viola PRIVATE viola_crypto viola_module_loader)
    target_compile_options(viola PRIVATE
      -Os -Wall -Wextra -Werror -ffunction-sections -fdata-sections)
    target_link_options(viola PRIVATE -Wl,--gc-sections)
    tosya_enable_clang_tidy(viola C)
    tosya_embed_viola_identity(viola 1)
    if(ANDROID)
      target_compile_options(viola_lkmloader PRIVATE
        -O2 -flto -fPIE -fno-unwind-tables -fno-asynchronous-unwind-tables)
      target_compile_options(viola_module_loader PRIVATE
        -O2 -flto -fPIE -fno-unwind-tables -fno-asynchronous-unwind-tables)
      target_compile_options(viola PRIVATE
        -O2 -flto -fPIE -fno-unwind-tables -fno-asynchronous-unwind-tables)
      target_link_options(viola PRIVATE
        -pie -flto -Wl,--lto-O2 -Wl,-z,max-page-size=16384)
    endif()
  endif()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_executable(netlink_test EXCLUDE_FROM_ALL tests/netlink_test.cpp)
  target_link_libraries(netlink_test PRIVATE tosya_sync_core)
  target_link_options(netlink_test PRIVATE
    "LINKER:--wrap=socket,--wrap=bind,--wrap=setsockopt,--wrap=send,--wrap=recv")
  target_compile_options(netlink_test PRIVATE -Wall -Wextra -UNDEBUG -fno-exceptions -fno-rtti)
  add_executable(rules_test EXCLUDE_FROM_ALL tests/rules_test.cpp)
  target_link_libraries(rules_test PRIVATE tosya_sync_core)
  target_compile_options(rules_test PRIVATE -Wall -Wextra -fno-exceptions -fno-rtti)
  add_executable(syncer_test EXCLUDE_FROM_ALL tests/syncer_test.cpp)
  target_link_libraries(syncer_test PRIVATE tosya_sync_core)
  target_link_options(syncer_test PRIVATE
    "LINKER:--wrap=flock,--wrap=pread,--wrap=pwrite,--wrap=ftruncate")
  target_compile_options(syncer_test PRIVATE -Wall -Wextra -fno-exceptions -fno-rtti)
endif()
