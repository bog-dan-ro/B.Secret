// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include "session/Export.hpp"

#include <QString>

#include <cstdint>

namespace bsecret::session {

/*!
 * B.Secret's mark for a session (handoff 05, A8): a shape and a colour the desktop picks at random when it starts and
 * draws where only it can — on every prompt that is Prompt::marked, and somewhere the user can compare it with. It is
 * worth something only while no program of the user can read it from there.
 */
struct BSECRET_SESSION_EXPORT Mark
{
    enum Shape { Circle, Square, Triangle, Diamond, Star, Cross, Hexagon, Drop };
    static constexpr int kShapes = 8;
    static constexpr int kColours = 8;
    int shape = Circle;
    int colour = 0;

    static Mark random();
    uint32_t rgb() const; // 0xRRGGBB
    //! In words: "a blue star".
    QString description() const;
};

} // namespace bsecret::session
