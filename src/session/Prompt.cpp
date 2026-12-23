// SPDX-License-Identifier: LGPL-3.0-or-later
#include "session/Prompt.hpp"

#include "proto/Prompt.hpp"
#include "session/Texts.hpp"

#include <algorithm>

namespace bsecret::session {

namespace {

bool passes(const Prompt::Check &check, const QByteArray &value)
{
    if (value.size() < check.min || (check.max && value.size() > check.max) || value.size() % check.multiple != 0)
        return false;
    return std::ranges::all_of(value, [&](char c) {
        const bool digit = c >= '0' && c <= '9';
        switch (check.characters) {
        case Prompt::Check::Characters::Digits:
            return digit;
        case Prompt::Check::Characters::Hex:
            return digit || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        case Prompt::Check::Characters::Any:
            break;
        }
        return true;
    });
}

} // namespace

Answer::Answer(uint32_t id, uint8_t consent, const QString &secret)
    : m_id(id), m_consent(consent), m_secret(secret.toUtf8())
{
}

Answer::~Answer()
{
    // A shared secret is another copy's to wipe; data() would wipe a detached duplicate of it.
    if (m_secret.isDetached())
        wipe(m_secret);
}

std::expected<Answer, Refusal> Prompt::press(int button, const QStringList &typed) const
{
    if (button < 0 || button >= buttons.size())
        return std::unexpected(Refusal{});
    const Button &pressed = buttons.at(button);
    if (!pressed.takesFields)
        return Answer(id, pressed.consent);
    const Answer answer(id, pressed.consent, typed.value(0));
    // An empty field is no answer and nothing to complain about, except in the SSH prompt: it has two buttons that
    // take the PIN, and says what they want.
    if (answer.m_secret.isEmpty() && check.min > 0 && type != proto::kSshSignPrompt)
        return std::unexpected(Refusal{});
    if (fields.size() > 1 && typed.value(1) != typed.value(0))
        return std::unexpected(Refusal{ differText(), 1, 1 });
    if (!passes(check, answer.m_secret))
        return std::unexpected(check.refusal);
    return answer;
}

std::expected<Answer, Refusal> Prompt::submit(const QStringList &typed) const
{
    if (typed.value(0).isEmpty() && check.min > 0)
        return std::unexpected(Refusal{}); // Enter alone never answers
    return press(enter, typed);
}

} // namespace bsecret::session
