# SPDX-License-Identifier: GPL-3.0-or-later
# One static library per directory; executables link only what they are allowed to.

# libc only
add_library(bsecret_base STATIC
    base/Bytes.cpp base/Bytes.hpp
    base/Error.cpp base/Error.hpp
    base/Fd.hpp
    base/SecureArena.cpp base/SecureArena.hpp)
target_include_directories(bsecret_base PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
