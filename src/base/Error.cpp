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
    }
    return "unknown error";
}

} // namespace bsecret
