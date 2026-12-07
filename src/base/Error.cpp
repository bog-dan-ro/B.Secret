// SPDX-License-Identifier: LGPL-3.0-or-later
#include "Error.hpp"

namespace bsecret {

const char *errorText(Errc code)
{
    switch (code) {
    case Errc::System:
        return "system call failed";
    case Errc::ArenaFull:
        return "secure arena full";
    case Errc::Malformed:
        return "malformed input";
    case Errc::Unsupported:
        return "unsupported version or feature";
    case Errc::TooLarge:
        return "too large";
    case Errc::AuthFailed:
        return "authentication failed";
    case Errc::NotFound:
        return "not found";
    case Errc::Busy:
        return "locked by another writer";
    case Errc::Transport:
        return "smart card transport failed";
    case Errc::CardStatus:
        return "unexpected card status";
    case Errc::PinRefused:
        return "wrong PIN";
    case Errc::PinBlocked:
        return "PIN blocked";
    case Errc::Policy:
        return "refused by policy";
    case Errc::Tpm:
        return "TPM error";
    }
    return "unknown error";
}

} // namespace bsecret
