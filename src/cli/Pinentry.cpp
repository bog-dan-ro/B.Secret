// SPDX-License-Identifier: GPL-3.0-or-later
#include "Pinentry.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <unistd.h>

#ifndef BSECRET_VERSION
#  define BSECRET_VERSION "0"
#endif

namespace bsecret::pinentry {

namespace {

constexpr size_t kMaxShort = 255; // the str8 fields of an Ask

std::string upper(std::string_view s)
{
    std::string u(s);
    for (char &c : u)
        c = static_cast<char>(c >= 'a' && c <= 'z' ? c - 'a' + 'A' : c);
    return u;
}

std::string clip(std::string s, size_t max)
{
    if (s.size() > max)
        s.resize(max);
    return s;
}

// gpg-agent's "owner=PID/UID HOST": the client it serves, as it reports it.
std::string owner(std::string_view v)
{
    const size_t slash = v.find('/'), space = v.find(' ');
    if (slash == std::string_view::npos || space == std::string_view::npos || slash > space)
        return clip(std::string(v), kMaxShort);
    return clip("process " + std::string(v.substr(0, slash)) + " (uid "
                        + std::string(v.substr(slash + 1, space - slash - 1)) + ") on "
                        + std::string(v.substr(space + 1)),
                kMaxShort);
}

} // namespace

std::string percentDecode(std::string_view s)
{
    auto digit = [](char c) -> int {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    };
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            const int hi = digit(s[i + 1]), lo = digit(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>(hi << 4 | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(s[i]);
    }
    return out;
}

std::string label(std::string_view s)
{
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '_') {
            if (i + 1 < s.size() && s[i + 1] == '_') {
                out.push_back('_');
                ++i;
            }
            continue;
        }
        out.push_back(s[i]);
    }
    return out;
}

void Session::greet()
{
    m_write(view("OK Pleased to meet you\n"));
}

void Session::ok()
{
    m_write(view("OK\n"));
}

void Session::err(uint32_t code, std::string_view text)
{
    char line[160];
    const int n = std::snprintf(line, sizeof line, "ERR %u %.*s\n", code, static_cast<int>(text.size()), text.data());
    m_write(ByteView(reinterpret_cast<const uint8_t *>(line), static_cast<size_t>(std::min<int>(n, sizeof line - 1))));
}

void Session::data(ByteView bytes)
{
    // "D " + every byte escaped at worst + "\n": a GETPIN answer is at most kMaxAskAnswer bytes.
    uint8_t line[2 + 3 * proto::kMaxAskAnswer + 1];
    size_t n = 0;
    line[n++] = 'D';
    line[n++] = ' ';
    for (uint8_t b : bytes.first(std::min(bytes.size(), proto::kMaxAskAnswer))) {
        if (b == '%' || b == '\r' || b == '\n') {
            static constexpr char kHex[] = "0123456789ABCDEF";
            line[n++] = '%';
            line[n++] = static_cast<uint8_t>(kHex[b >> 4]);
            line[n++] = static_cast<uint8_t>(kHex[b & 15]);
        } else {
            line[n++] = b;
        }
    }
    line[n++] = '\n';
    m_write(ByteView(line, n));
    explicit_bzero(line, sizeof line);
}

proto::AskRequest Session::request(proto::AskKind kind)
{
    m_text = m_error.empty() ? m_description : m_error + "\n\n" + m_description;
    if (m_text.size() > proto::kMaxAskText)
        m_text.resize(proto::kMaxAskText);
    return proto::AskRequest{ kind, m_title, m_text, m_prompt, m_ok, m_cancel, m_reported };
}

void Session::getpin()
{
    auto answer = m_ask(request(m_repeat ? proto::AskKind::NewSecret : proto::AskKind::Secret));
    const bool repeat = m_repeat;
    m_error.clear();
    m_repeat = false;
    if (!answer)
        return err(kErrGeneral, "General error <Pinentry>");
    if (!answer->yes)
        return err(kErrCancelled, "Operation cancelled <Pinentry>");
    data(answer->value);
    if (repeat)
        m_write(view("S PIN_REPEATED\n")); // B.QS asked twice: gpg-agent need not ask again
    ok();
}

void Session::confirm(bool oneButton)
{
    auto answer = m_ask(request(oneButton ? proto::AskKind::Message : proto::AskKind::Confirm));
    m_error.clear();
    if (!answer)
        return err(kErrGeneral, "General error <Pinentry>");
    if (!answer->yes && !oneButton)
        return err(kErrNotConfirmed, "Not confirmed <Pinentry>");
    ok();
}

void Session::tooLong()
{
    err(kErrLineTooLong, "Line too long <User defined source 1>");
}

bool Session::line(std::string_view line)
{
    if (line.empty() || line.front() == '#')
        return true; // Assuan: empty lines and comments are ignored
    const size_t space = line.find(' ');
    const std::string command = upper(line.substr(0, space));
    const std::string arg = space == std::string_view::npos ? std::string() : percentDecode(line.substr(space + 1));

    if (command == "BYE") {
        m_write(view("OK closing connection\n"));
        return false;
    }
    if (command == "OPTION") {
        // "name=value" or "name value"; only the requester's report is kept.
        if (arg.starts_with("owner=") || arg.starts_with("owner "))
            m_reported = owner(std::string_view(arg).substr(6));
        ok();
    } else if (command == "GETINFO") {
        if (arg == "flavor") {
            data(view("bsecret"));
        } else if (arg == "version") {
            data(view(BSECRET_VERSION));
        } else if (arg == "pid") {
            char pid[16];
            std::snprintf(pid, sizeof pid, "%d", static_cast<int>(getpid()));
            data(view(pid));
        }
        ok();
    } else if (command == "SETDESC") {
        m_description = clip(arg, proto::kMaxAskText);
        ok();
    } else if (command == "SETPROMPT") {
        m_prompt = clip(arg, kMaxShort);
        ok();
    } else if (command == "SETTITLE") {
        m_title = clip(arg, kMaxShort);
        ok();
    } else if (command == "SETERROR") {
        m_error = clip(arg, kMaxShort);
        ok();
    } else if (command == "SETOK") {
        m_ok = clip(label(arg), kMaxShort);
        ok();
    } else if (command == "SETCANCEL") {
        m_cancel = clip(label(arg), kMaxShort);
        ok();
    } else if (command == "SETREPEAT") {
        m_repeat = true;
        ok();
    } else if (command == "GETPIN") {
        getpin();
    } else if (command == "CONFIRM") {
        confirm(arg == "--one-button");
    } else if (command == "MESSAGE") {
        confirm(true);
    } else if (command == "RESET") {
        for (std::string *s : { &m_title, &m_description, &m_prompt, &m_error, &m_ok, &m_cancel, &m_reported })
            s->clear();
        m_repeat = false;
        ok();
    } else if (command == "SETKEYINFO" || command == "SETNOTOK" || command == "SETREPEATERROR"
               || command == "SETREPEATOK" || command == "SETQUALITYBAR" || command == "SETQUALITYBAR_TT"
               || command == "SETGENPIN" || command == "SETGENPIN_TT" || command == "SETTIMEOUT" || command == "NOP") {
        ok(); // accepted, not used: B.QS words repeats and errors itself; there is no cache and no timeout
    } else {
        err(kErrUnknownCommand, "Unknown IPC command <User defined source 1>");
    }
    return true;
}

} // namespace bsecret::pinentry
