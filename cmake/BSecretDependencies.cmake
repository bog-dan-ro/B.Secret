# SPDX-License-Identifier: GPL-3.0-or-later
# Only src/crypto may use libsodium and libcrypto; only src/custody/piv uses libpcsclite.
find_package(PkgConfig REQUIRED)
pkg_check_modules(sodium REQUIRED IMPORTED_TARGET libsodium>=1.0.18)
pkg_check_modules(pcsclite REQUIRED IMPORTED_TARGET libpcsclite)
find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto)

# SafeCpp: the installed package, else the tagged release from GitHub.
include(FetchContent)
FetchContent_Declare(SafeCpp
    GIT_REPOSITORY https://github.com/bog-dan-ro/SafeCPP.git
    GIT_TAG v1.0
    GIT_SHALLOW TRUE
    FIND_PACKAGE_ARGS 1.0 CONFIG)
FetchContent_MakeAvailable(SafeCpp)

if(BSECRET_BUILD_TESTS)
    find_package(doctest REQUIRED)
endif()
