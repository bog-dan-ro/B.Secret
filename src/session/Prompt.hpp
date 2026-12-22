// SPDX-License-Identifier: LGPL-3.0-or-later
// A prompt of B.Secret as a desktop draws it (docs/session.md): texts, fields and buttons, and what a button does with
// what was typed. Which prompt it is does not matter to the view: a new prompt type needs no change there.
#pragma once

#include "session/Export.hpp"

#include <QByteArray>
#include <QList>
#include <QString>
#include <QStringList>

#include <cstdint>
#include <expected>

namespace bsecret::session {

//! What Channel::answer() sends. Only a Prompt makes one; the last copy wipes the secret.
class BSECRET_SESSION_EXPORT Answer
{
public:
    Answer(const Answer &) = default;
    Answer &operator=(const Answer &) = default;
    ~Answer();

private:
    friend struct Prompt;
    friend class Channel;
    Answer(uint32_t id, uint8_t consent, const QString &secret = {});

    uint32_t m_id;
    uint8_t m_consent; // proto::Consent; a secret prompt: 0 cancelled, else the secret counts
    QByteArray m_secret;
};

//! Why a button did not answer. The prompt stays: show \a error unless it is empty (then nothing happens at all),
//! empty the fields from \a clearFrom on, move the focus to \a focus unless it is negative.
struct Refusal
{
    QString error;
    int clearFrom = 2;
    int focus = -1;
};

/*!
 * Draw, in this order: the title (with the session's mark when \a marked), \a from, \a text, \a secret (large, fixed
 * width), the fields, the error line, the buttons. All of it is plain text, never rich text: programs supply parts of
 * it. The focus goes through the fields, then the buttons, and starts at \a focus.
 *
 * Enter in a field moves to the next one and in the last one calls submit(); Enter or Space on a button, or a click,
 * calls press(); Escape is cancel(). Each takes the fields' contents as typed.
 */
struct BSECRET_SESSION_EXPORT Prompt
{
    struct Field
    {
        QString placeholder;
        int maxLength = 64;
        bool hidden = true; // echo as a password
    };
    enum class Role {
        No,
        Yes,
        Alternative, // another way to say yes
    };
    struct Button
    {
        QString text;
        Role role = Role::No;
        uint8_t consent = 0; // what it answers, a proto::Consent
        bool takesFields = false; // only with what the fields hold, if that passes the check
    };
    //! What the first field must hold; a second field always repeats it.
    struct Check
    {
        enum class Characters { Any, Digits, Hex };
        int min = 1; // bytes; 0: an empty field is an answer too
        int max = 0; // 0: no bound here
        int multiple = 1;
        Characters characters = Characters::Any;
        Refusal refusal; // when it does not
    };

    uint32_t id = 0;
    uint16_t type = 0; // the protocol's (docs/protocols.md §3); a view does not need it
    bool marked = true; // B.Secret's own prompt; never another program's question
    QString title;
    QString from; // who asks, in B.Secret's words
    QString text;
    bool quoted = false; // text is another program's: set it apart as a quotation
    QString secret; // a recovery key to write down
    QString error; // what was wrong the last time
    QList<Field> fields; // 0 to 2
    QList<Button> buttons;
    int focus = 0; // an index into the fields, then the buttons
    int enter = 0; // the button submit() presses
    Check check;

    std::expected<Answer, Refusal> press(int button, const QStringList &typed) const;
    std::expected<Answer, Refusal> submit(const QStringList &typed) const;
    Answer cancel() const { return Answer(id, 0); }
};

} // namespace bsecret::session
