// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <expected>

namespace bsecret {

// The values travel in protocol replies (docs/protocols.md; 0 there means success): never renumber,
// only append.
enum class Errc : uint8_t {
    System = 1, // a system call failed; detail = errno
    ArenaFull = 2, // no room left in the SecureArena
    Malformed = 3, // input that does not follow the format
    Unsupported = 4, // a version, suite, flag or critical recipient this build does not know
    TooLarge = 5, // a length or count above its bound
    AuthFailed = 6, // a MAC or AEAD tag did not verify: wrong key or tampered data
    NotFound = 7, // no such secret, or no recipient of the wanted kind
    Busy = 8, // the vault is locked by another writer
    Transport = 9, // the PC/SC layer failed; detail = its return code
    CardStatus = 10, // the card answered an unexpected status word; detail = SW1 SW2
    PinRefused = 11, // VERIFY failed; detail = tries left
    PinBlocked = 12, // no PIN tries left
    Policy = 13, // refused by a safety rule, e.g. the PIN counter changed since the prompt
    Tpm = 14, // the TPM or its TSS failed; detail = TSS2_RC
};
constexpr Errc kLastErrc = Errc::Tpm;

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
