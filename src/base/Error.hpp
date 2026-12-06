// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <expected>

namespace bsecret {

enum class Errc : uint8_t {
    System, // a system call failed; detail = errno
    ArenaFull, // no room left in the SecureArena
    Malformed, // input that does not follow the format
    Unsupported, // a version, suite, flag or critical recipient this build does not know
    TooLarge, // a length or count above its bound
    AuthFailed, // a MAC or AEAD tag did not verify: wrong key or tampered data
    NotFound, // no such secret, or no recipient of the wanted kind
    Busy, // the vault is locked by another writer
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
