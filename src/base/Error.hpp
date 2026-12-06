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
    Transport, // the PC/SC layer failed; detail = its return code
    CardStatus, // the card answered an unexpected status word; detail = SW1 SW2
    PinRefused, // VERIFY failed; detail = tries left
    PinBlocked, // no PIN tries left
    Policy, // refused by a safety rule, e.g. the PIN counter changed since the prompt
    Tpm, // the TPM or its TSS failed; detail = TSS2_RC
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
