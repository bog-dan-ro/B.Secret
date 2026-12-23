// SPDX-License-Identifier: LGPL-3.0-or-later
// Inside the library only: a decoded prompt in words.
#pragma once

#include "proto/Prompt.hpp"
#include "session/Prompt.hpp"

namespace bsecret::session {

//! The prompt to draw; not for a StateNote or a LaunchQuery, which nothing draws.
Prompt promptOf(uint32_t id, const proto::Prompt &prompt);
QString differText();

template <typename T>
void wipe(T &bytes)
{
    // volatile: the compiler may not drop stores to memory about to be freed.
    volatile auto *p = bytes.data();
    for (decltype(bytes.size()) i = 0; i < bytes.size(); ++i)
        p[i] = 0;
}

} // namespace bsecret::session
