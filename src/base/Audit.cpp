// SPDX-License-Identifier: GPL-3.0-or-later
#include "Audit.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <syslog.h>

namespace bsecret::audit {

namespace {

const char *g_ident = "bsecret";
bool g_stderr = true; // until open(): code run inside the tests never writes to the journal

void appendHex(std::string &out, uint8_t b)
{
    static constexpr char kDigits[] = "0123456789abcdef";
    out += kDigits[b >> 4];
    out += kDigits[b & 15];
}

} // namespace

void open(const char *ident)
{
    g_ident = ident;
    const char *mode = std::getenv("BSECRET_AUDIT");
    g_stderr = mode && std::strcmp(mode, "stderr") == 0;
    if (!g_stderr) {
        tzset(); // syslog() stamps lines in local time: read /etc/localtime now, not under Landlock
        openlog(ident, LOG_NDELAY | LOG_PID, LOG_AUTHPRIV);
    }
}

void event(std::string_view name, std::initializer_list<Field> fields)
{
    std::string line(name);
    for (const Field &f : fields) {
        line += ' ';
        line += f.key;
        line += '=';
        line += escape(f.value);
    }
    if (g_stderr)
        std::fprintf(stderr, "%s: audit: %s\n", g_ident, line.c_str());
    else
        syslog(LOG_AUTHPRIV | LOG_NOTICE, "%s", line.c_str());
}

std::string escape(std::string_view value)
{
    std::string out;
    for (const char c : value) {
        const auto b = static_cast<uint8_t>(c);
        if (b > 0x20 && b < 0x7f && c != '"' && c != '\\' && c != '=') {
            out += c;
        } else {
            out += "\\x";
            appendHex(out, b);
        }
    }
    return out;
}

std::string hex(ByteView bytes)
{
    std::string out;
    for (const uint8_t b : bytes)
        appendHex(out, b);
    return out;
}

const char *errorName(Errc code)
{
    switch (code) {
    case Errc::System:
        return "system";
    case Errc::ArenaFull:
        return "arena-full";
    case Errc::Malformed:
        return "malformed";
    case Errc::Unsupported:
        return "unsupported";
    case Errc::TooLarge:
        return "too-large";
    case Errc::AuthFailed:
        return "auth-failed";
    case Errc::NotFound:
        return "not-found";
    case Errc::Busy:
        return "busy";
    case Errc::Transport:
        return "transport";
    case Errc::CardStatus:
        return "card-status";
    case Errc::PinRefused:
        return "pin-refused";
    case Errc::PinBlocked:
        return "pin-blocked";
    case Errc::Policy:
        return "policy";
    case Errc::Tpm:
        return "tpm";
    }
    return "unknown";
}

} // namespace bsecret::audit
