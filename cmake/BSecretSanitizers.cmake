# SPDX-License-Identifier: GPL-3.0-or-later
# Host-only sanitizer and fuzzer instrumentation (design A.4/A.5). Never in a shipped build.
# sparc64 GCC has no ASan, so these are refused there.
set(BSECRET_SANITIZE "" CACHE STRING "Sanitizers for a host test build, e.g. address;undefined or thread")

if(BSECRET_SANITIZE OR BSECRET_FUZZ)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "sparc")
        message(FATAL_ERROR "Sanitizers and fuzzing are host-only (no ASan in sparc64 GCC)")
    endif()
endif()

if(BSECRET_SANITIZE)
    list(JOIN BSECRET_SANITIZE "," _bsecret_sanitizers)
    add_compile_options(-fsanitize=${_bsecret_sanitizers} -fno-sanitize-recover=all -fno-omit-frame-pointer)
    add_link_options(-fsanitize=${_bsecret_sanitizers})
    # The core's Landlock ruleset then lets it read its own /proc/<pid> (LeakSanitizer at exit).
    add_compile_definitions(BSECRET_SANITIZED)
endif()

if(BSECRET_FUZZ)
    if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        message(FATAL_ERROR "BSECRET_FUZZ needs clang (libFuzzer)")
    endif()
    # Coverage for everything; only the fuzz executables link the libFuzzer main.
    add_compile_options(-fsanitize=fuzzer-no-link)
endif()
