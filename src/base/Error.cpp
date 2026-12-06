// SPDX-License-Identifier: GPL-3.0-or-later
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
    }
    return "unknown error";
}

} // namespace bsecret
