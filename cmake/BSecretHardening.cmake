# SPDX-License-Identifier: GPL-3.0-or-later
# Build hardening for every target (design A.1).
# GCC: -fhardened (FORTIFY_SOURCE=3, GLIBCXX_ASSERTIONS, auto-var-init=zero, stack protector +
#      clash protection, and -fcf-protection=full on x86 only).
# Clang (host sanitizer/fuzz builds): the same set spelled out.
# FORTIFY_SOURCE is left out of sanitizer builds: it hides accesses from ASan.
include(CheckPIESupported)
check_pie_supported()

option(BSECRET_WERROR "Treat warnings as errors" OFF)

if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" AND NOT BSECRET_SANITIZE)
    # Compile side only: -fhardened drops its linker part when other link options are given,
    # so relro/now/PIE are spelled out below for every compiler.
    add_compile_options(-fhardened)
else()
    add_compile_options(-fstack-protector-strong -fstack-clash-protection -ftrivial-auto-var-init=zero
                        -D_GLIBCXX_ASSERTIONS)
    if(NOT BSECRET_SANITIZE)
        add_compile_options(-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3)
    endif()
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|amd64|i.86")
        add_compile_options(-fcf-protection=full)
    endif()
endif()

add_compile_options(-fno-strict-aliasing)
add_link_options(-Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -Wl,-z,separate-code)

add_compile_options(-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Wold-style-cast -Wcast-qual -Wformat=2)
if(BSECRET_WERROR)
    add_compile_options(-Werror)
endif()
