# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.31)

project(BSecret VERSION 0.4.0 DESCRIPTION "Hardened secret manager for B.QS" LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

option(BSECRET_BUILD_TESTS "Build the unit tests" ON)
option(BSECRET_FUZZ "Build the libFuzzer targets (clang, host only)" OFF)
option(BSECRET_WITH_MANAGER "Build bsecret-manager, the Qt Widgets manager (handoff 10)" ON)

list(APPEND CMAKE_MODULE_PATH ${CMAKE_CURRENT_SOURCE_DIR}/cmake)
include(BSecretSanitizers)
include(BSecretHardening)
include(BSecretDependencies)

add_subdirectory(src)
add_subdirectory(data)

if(BSECRET_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

if(BSECRET_FUZZ)
    add_subdirectory(fuzz)
endif()
