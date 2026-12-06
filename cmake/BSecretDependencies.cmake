# SPDX-License-Identifier: GPL-3.0-or-later
# Only src/crypto may use libsodium and libcrypto; only src/custody/piv uses libpcsclite, only
# src/custody/tpm tpm2-tss and only src/broker libsystemd.
find_package(PkgConfig REQUIRED)
pkg_check_modules(sodium REQUIRED IMPORTED_TARGET libsodium>=1.0.18)
pkg_check_modules(pcsclite REQUIRED IMPORTED_TARGET libpcsclite)
find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto)
# sd-event (and later sd-bus) for the broker only: bsecret-core must not link libsystemd (R3).
pkg_check_modules(systemd REQUIRED IMPORTED_TARGET libsystemd>=253)

# The TPM custody: AUTO builds it when tpm2-tss is found (not on the Sun Blade, which has no TPM).
set(BSECRET_WITH_TPM AUTO CACHE STRING "TPM 2.0 custody through tpm2-tss: AUTO, ON or OFF")
set_property(CACHE BSECRET_WITH_TPM PROPERTY STRINGS AUTO ON OFF)
set(BSECRET_HAVE_TPM OFF)
if(BSECRET_WITH_TPM STREQUAL "ON")
    pkg_check_modules(tss2 REQUIRED IMPORTED_TARGET tss2-esys tss2-mu tss2-tctildr)
    set(BSECRET_HAVE_TPM ON)
elseif(BSECRET_WITH_TPM STREQUAL "AUTO")
    pkg_check_modules(tss2 QUIET IMPORTED_TARGET tss2-esys tss2-mu tss2-tctildr)
    if(tss2_FOUND)
        set(BSECRET_HAVE_TPM ON)
    endif()
elseif(NOT BSECRET_WITH_TPM STREQUAL "OFF")
    message(FATAL_ERROR "BSECRET_WITH_TPM must be AUTO, ON or OFF, not '${BSECRET_WITH_TPM}'")
endif()
message(STATUS "TPM custody: ${BSECRET_HAVE_TPM} (BSECRET_WITH_TPM=${BSECRET_WITH_TPM})")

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
