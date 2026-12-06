// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "Hex.hpp"
#include "base/SecureArena.hpp"

#include <doctest/doctest.h>

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>

namespace bsecret::test {

// n bytes in the arena, filled with fill.
inline SecureBuffer secure(size_t n, uint8_t fill)
{
    auto b = secureArena().allocate(n);
    REQUIRE(b);
    for (uint8_t &v : b->span())
        v = fill;
    return std::move(*b);
}

inline SecureBuffer secure(ByteView from)
{
    auto b = secureArena().allocate(from.size());
    REQUIRE(b);
    std::copy(from.begin(), from.end(), b->data());
    return std::move(*b);
}

} // namespace bsecret::test
