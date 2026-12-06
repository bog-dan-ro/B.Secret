// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <expected>

namespace bsecret {

enum class Errc : uint8_t {
    System, // a system call failed; detail = errno
    ArenaFull, // no room left in the SecureArena
};

struct Error
{
    Errc code;
    long detail = 0;
};

template <typename T>
using Result = std::expected<T, Error>;

inline std::unexpected<Error> fail(Errc code, long detail = 0)
{
    return std::unexpected(Error{ code, detail });
}

const char *errorText(Errc code);

} // namespace bsecret
