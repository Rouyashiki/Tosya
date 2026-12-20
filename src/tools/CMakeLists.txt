# Userspace tools for tosya (uidbench + tosya-sync), cross-compiled for arm64
# or built on host for unit tests.
cmake_minimum_required(VERSION 3.22)
project(tosya_tools C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include("${CMAKE_CURRENT_SOURCE_DIR}/../../cmake/ClangTidy.cmake")

add_executable(uidbench uidbench.c)
target_compile_definitions(uidbench PRIVATE _GNU_SOURCE)
target_compile_options(uidbench PRIVATE -Wall -Wextra)
tosya_enable_clang_tidy(uidbench C)

add_library(tosya_sync_core STATIC
  tosya-sync/json.cpp
  tosya-sync/log.cpp
  tosya-sync/netlink.cpp
  tosya-sync/packages.cpp
  tosya-sync/paths.cpp
  tosya-sync/rules.cpp
  tosya-sync/syncer.cpp
  tosya-sync/watcher.cpp
  tosya-sync/xml_abx.cpp)
get_filename_component(TOSYA_INCLUDE_DIR
  "${CMAKE_CURRENT_SOURCE_DIR}/../include" ABSOLUTE)
target_include_directories(tosya_sync_core PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/tosya-sync"
  "${TOSYA_INCLUDE_DIR}")
target_compile_options(tosya_sync_core PRIVATE
  -Wall -Wextra -fno-exceptions -fno-rtti)
tosya_enable_clang_tidy(tosya_sync_core CXX)

add_executable(tosya-sync tosya-sync/main.cpp)
target_link_libraries(tosya-sync PRIVATE tosya_sync_core)
target_compile_options(tosya-sync PRIVATE
  -Wall -Wextra -fno-exceptions -fno-rtti)
tosya_enable_clang_tidy(tosya-sync CXX)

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
