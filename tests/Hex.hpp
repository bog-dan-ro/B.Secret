// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "base/Bytes.hpp"

#include <string>
#include <string_view>

namespace bsecret::test {

// Hex digits to bytes; spaces are ignored.
inline Bytes hex(std::string_view text)
{
    std::string digits;
    for (char c : text) {
        if (c != ' ')
            digits.push_back(c);
    }
    auto nibble = [](char c) { return static_cast<uint8_t>(c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10); };
    Bytes out;
    for (size_t i = 0; i + 1 < digits.size(); i += 2)
        out.push_back(static_cast<uint8_t>(nibble(digits[i]) << 4 | nibble(digits[i + 1])));
    return out;
}

} // namespace bsecret::test
