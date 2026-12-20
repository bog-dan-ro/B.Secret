// SPDX-License-Identifier: GPL-3.0-or-later
// pinentry-bsecret's Assuan side (handoff 05, A): the subset gpg-agent 2.4 speaks to a pinentry
// (findings/bsecret-askpass-agent-20261219/pinentry.log). Every question becomes a native Ask, which B.Secret
// has B.QS draw with the requester above it. Nothing is stored: OPTION allow-external-password-cache and
// SETKEYINFO are accepted and ignored, as there is no cache to answer from.
#pragma once

#include "proto/Native.hpp"

#include <functional>
#include <string>
#include <string_view>

namespace bsecret::pinentry {

constexpr size_t kMaxLine = 1000; // Assuan's line limit, without the newline

// libgpg-error codes as pinentry sends them (source in the top byte).
constexpr uint32_t kErrCancelled = (5u << 24) | 99; // GPG_ERR_CANCELED from the pinentry
constexpr uint32_t kErrNotConfirmed = (5u << 24) | 114;
constexpr uint32_t kErrGeneral = (5u << 24) | 1;
constexpr uint32_t kErrUnknownCommand = (32u << 24) | 275; // GPG_ERR_ASS_UNKNOWN_CMD, user source 1
constexpr uint32_t kErrLineTooLong = (32u << 24) | 271;

struct Answer
{
    bool yes = false;
    ByteView value; // a GETPIN's answer, wherever the asker keeps it (the client's SecureArena buffer)
};
using Ask = std::function<Result<Answer>(const proto::AskRequest &)>;
using Write = std::function<void(ByteView)>;

class Session
{
public:
    Session(Ask ask, Write write) : m_ask(std::move(ask)), m_write(std::move(write)) { }

    void greet();
    // One request line, without its newline. False after BYE: the caller stops reading.
    bool line(std::string_view line);
    // A line that exceeded kMaxLine (the caller dropped the rest of it).
    void tooLong();

private:
    void ok();
    void err(uint32_t code, std::string_view text);
    void data(ByteView bytes); // a D line, escaped, built in a buffer wiped afterwards
    proto::AskRequest request(proto::AskKind kind);
    void getpin();
    void confirm(bool oneButton);

    Ask m_ask;
    Write m_write;
    std::string m_title, m_description, m_prompt, m_error, m_ok, m_cancel, m_reported, m_text;
    bool m_repeat = false;
};

// %XX escapes decoded (Assuan's; a malformed one is kept as it is).
std::string percentDecode(std::string_view s);
// A button label without GTK-style mnemonic underscores ("_OK" -> "OK", "__" -> "_").
std::string label(std::string_view s);

} // namespace bsecret::pinentry
