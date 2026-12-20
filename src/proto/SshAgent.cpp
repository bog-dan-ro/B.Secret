// SPDX-License-Identifier: GPL-3.0-or-later
#include "SshAgent.hpp"

#include <algorithm>

namespace bsecret::proto::ssh {

namespace {

// Big-endian reader with sticky failure, like base's Reader.
class In
{
public:
    explicit In(ByteView b) : m_b(b) { }
    bool ok() const { return m_ok; }
    bool atEnd() const { return m_ok && m_b.empty(); }
    void fail() { m_ok = false; }
    uint8_t u8()
    {
        if (!take(1))
            return 0;
        const uint8_t v = m_b[0];
        m_b = m_b.subspan(1);
        return v;
    }
    uint32_t u32()
    {
        if (!take(4))
            return 0;
        const uint32_t v = static_cast<uint32_t>(m_b[0]) << 24 | static_cast<uint32_t>(m_b[1]) << 16
                | static_cast<uint32_t>(m_b[2]) << 8 | m_b[3];
        m_b = m_b.subspan(4);
        return v;
    }
    ByteView string()
    {
        const uint32_t n = u32();
        if (!take(n))
            return {};
        const ByteView v = m_b.first(n);
        m_b = m_b.subspan(n);
        return v;
    }
    std::string_view text()
    {
        const ByteView v = string();
        return { reinterpret_cast<const char *>(v.data()), v.size() };
    }
    // A non-negative mpint without its leading zero.
    ByteView mpint()
    {
        ByteView v = string();
        if (!v.empty() && (v[0] & 0x80))
            fail(); // negative
        while (!v.empty() && v[0] == 0)
            v = v.subspan(1);
        return v;
    }

private:
    bool take(size_t n)
    {
        if (!m_ok || n > m_b.size()) {
            m_ok = false;
            return false;
        }
        return true;
    }
    ByteView m_b;
    bool m_ok = true;
};

class Out
{
public:
    void u8(uint8_t v) { m_b.push_back(v); }
    void u32(uint32_t v)
    {
        for (int shift : { 24, 16, 8, 0 })
            m_b.push_back(static_cast<uint8_t>(v >> shift));
    }
    void string(ByteView v)
    {
        u32(static_cast<uint32_t>(v.size()));
        m_b.insert(m_b.end(), v.begin(), v.end());
    }
    void text(std::string_view v) { string(view(v)); }
    // A non-negative integer from big-endian bytes, as an mpint.
    void mpint(ByteView v)
    {
        while (!v.empty() && v[0] == 0)
            v = v.subspan(1);
        const bool pad = !v.empty() && (v[0] & 0x80);
        u32(static_cast<uint32_t>(v.size() + (pad ? 1 : 0)));
        if (pad)
            m_b.push_back(0);
        m_b.insert(m_b.end(), v.begin(), v.end());
    }
    Bytes framed() const
    {
        Out f;
        f.string(m_b);
        return f.m_b;
    }
    const Bytes &bytes() const { return m_b; }

private:
    Bytes m_b;
};

bool equals(ByteView b, std::string_view s)
{
    return b.size() == s.size() && std::equal(b.begin(), b.end(), s.begin());
}

// One DER INTEGER (short or long form length), positive (an ECDSA r or s is never zero); its value without
// leading zeros.
std::optional<ByteView> derInteger(ByteView &der)
{
    if (der.size() < 2 || der[0] != 0x02)
        return std::nullopt;
    size_t n = der[1], header = 2;
    if (n & 0x80) {
        if (n != 0x81 || der.size() < 3)
            return std::nullopt;
        n = der[2];
        header = 3;
    }
    if (n == 0 || der.size() < header + n)
        return std::nullopt;
    ByteView v = der.subspan(header, n);
    if (v[0] & 0x80)
        return std::nullopt; // negative
    der = der.subspan(header + n);
    while (!v.empty() && v[0] == 0)
        v = v.subspan(1);
    if (v.empty())
        return std::nullopt; // zero
    return v;
}

} // namespace

Result<AgentRequest> decodeAgentRequest(ByteView message)
{
    if (message.empty() || message.size() > kMaxAgentMessage)
        return fail(Errc::Malformed);
    In in(message);
    const uint8_t type = in.u8();
    AgentRequest request = Unsupported{ type };
    switch (type) {
    case kRequestIdentities:
        request = RequestIdentities{};
        break;
    case kSignRequest: {
        SignRequest r;
        r.key = in.string();
        r.data = in.string();
        r.flags = in.u32();
        request = r;
        break;
    }
    case kExtension: {
        const ByteView name = in.string();
        if (!equals(name, "session-bind@openssh.com"))
            return Unsupported{ type }; // another extension: its body is not ours to parse
        SessionBind b;
        b.hostKey = in.string();
        b.sessionId = in.string();
        b.signature = in.string();
        const uint8_t forwarding = in.u8();
        if (forwarding > 1)
            in.fail();
        b.forwarding = forwarding == 1;
        request = b;
        break;
    }
    default:
        return request; // unsupported: the rest is not parsed
    }
    if (!in.atEnd())
        return fail(Errc::Malformed);
    return request;
}

Bytes encodeIdentities(const std::vector<Identity> &identities)
{
    Out o;
    o.u8(kIdentitiesAnswer);
    o.u32(static_cast<uint32_t>(identities.size()));
    for (const Identity &i : identities) {
        o.string(i.key);
        o.text(i.comment);
    }
    return o.framed();
}

Bytes encodeSignResponse(ByteView signature)
{
    Out o;
    o.u8(kSignResponse);
    o.string(signature);
    return o.framed();
}

Bytes encodeStatus(uint8_t type)
{
    Out o;
    o.u8(type);
    return o.framed();
}

std::optional<PublicKey> parsePublicKey(ByteView blob)
{
    In in(blob);
    const std::string_view type = in.text();
    PublicKey k;
    if (type == "ssh-ed25519") {
        k.type = PublicKey::Type::Ed25519;
        k.key = in.string();
        if (k.key.size() != 32)
            return std::nullopt;
    } else if (type.starts_with("ecdsa-sha2-nistp")) {
        const std::string_view curve = in.text();
        if (type.substr(11) != curve)
            return std::nullopt; // "ecdsa-sha2-" + curve
        if (curve == "nistp256")
            k.type = PublicKey::Type::EcdsaP256;
        else if (curve == "nistp384")
            k.type = PublicKey::Type::EcdsaP384;
        else if (curve == "nistp521")
            k.type = PublicKey::Type::EcdsaP521;
        else
            return std::nullopt;
        k.key = in.string();
    } else if (type == "ssh-rsa") {
        k.type = PublicKey::Type::Rsa;
        k.e = in.mpint();
        k.n = in.mpint();
    } else {
        return std::nullopt;
    }
    if (!in.atEnd())
        return std::nullopt;
    return k;
}

std::optional<Signature> parseSignature(ByteView blob)
{
    In in(blob);
    Signature s;
    s.algorithm = in.text();
    s.payload = in.string();
    if (!in.atEnd())
        return std::nullopt;
    if (s.algorithm.starts_with("ecdsa-sha2-")) {
        In rs(s.payload);
        s.r = rs.mpint();
        s.s = rs.mpint();
        if (!rs.atEnd() || s.r.empty() || s.s.empty())
            return std::nullopt;
    }
    return s;
}

std::optional<UserAuth> parseUserAuth(ByteView data)
{
    In in(data);
    UserAuth a;
    a.sessionId = in.string();
    if (in.u8() != 50) // SSH_MSG_USERAUTH_REQUEST
        return std::nullopt;
    a.user = in.text();
    a.service = in.text();
    a.method = in.text();
    if (in.u8() != 1) // has a signature
        return std::nullopt;
    in.text(); // the public key algorithm
    a.key = in.string();
    if (a.method == "publickey-hostbound-v00@openssh.com") {
        a.hostKey = in.string(); // also bound by session-bind
        if (a.hostKey.empty())
            return std::nullopt;
    } else if (a.method != "publickey")
        return std::nullopt;
    if (!in.atEnd())
        return std::nullopt;
    return a;
}

Bytes p384KeyBlob(ByteView point)
{
    Out o;
    o.text("ecdsa-sha2-nistp384");
    o.text("nistp384");
    o.string(point);
    return o.bytes();
}

std::optional<Bytes> p384SignatureBlob(ByteView der)
{
    if (der.size() < 2 || der[0] != 0x30)
        return std::nullopt;
    size_t n = der[1], header = 2;
    if (n & 0x80) {
        if (n != 0x81 || der.size() < 3)
            return std::nullopt;
        n = der[2];
        header = 3;
    }
    if (der.size() != header + n)
        return std::nullopt;
    ByteView rest = der.subspan(header);
    const auto r = derInteger(rest);
    const auto s = derInteger(rest);
    if (!r || !s || !rest.empty() || r->size() > 48 || s->size() > 48)
        return std::nullopt;
    Out payload;
    payload.mpint(*r);
    payload.mpint(*s);
    Out o;
    o.text("ecdsa-sha2-nistp384");
    o.string(payload.bytes());
    return o.bytes();
}

std::string base64(ByteView bytes, bool padding)
{
    static constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    size_t i = 0;
    for (; i + 2 < bytes.size(); i += 3) {
        const uint32_t v =
                static_cast<uint32_t>(bytes[i]) << 16 | static_cast<uint32_t>(bytes[i + 1]) << 8 | bytes[i + 2];
        for (int shift : { 18, 12, 6, 0 })
            out.push_back(kAlphabet[v >> shift & 63]);
    }
    if (i < bytes.size()) {
        const bool two = i + 1 < bytes.size();
        const uint32_t v = static_cast<uint32_t>(bytes[i]) << 16 | (two ? static_cast<uint32_t>(bytes[i + 1]) << 8 : 0);
        out.push_back(kAlphabet[v >> 18 & 63]);
        out.push_back(kAlphabet[v >> 12 & 63]);
        if (two)
            out.push_back(kAlphabet[v >> 6 & 63]);
        if (padding)
            out.append(two ? "=" : "==");
    }
    return out;
}

std::optional<Bytes> unbase64(std::string_view text)
{
    Bytes out;
    uint32_t acc = 0;
    int bits = 0;
    size_t padding = 0;
    for (char ch : text) {
        int v = -1;
        if (ch >= 'A' && ch <= 'Z')
            v = ch - 'A';
        else if (ch >= 'a' && ch <= 'z')
            v = ch - 'a' + 26;
        else if (ch >= '0' && ch <= '9')
            v = ch - '0' + 52;
        else if (ch == '+')
            v = 62;
        else if (ch == '/')
            v = 63;
        else if (ch == '=' && ++padding <= 2)
            continue;
        if (v < 0 || padding > 0)
            return std::nullopt; // another character, or data after padding
        acc = acc << 6 | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>(acc >> bits));
        }
    }
    if (bits >= 6 || (acc & ((1u << bits) - 1)) != 0)
        return std::nullopt; // a lone sixth, or non-zero leftover bits
    return out;
}

namespace {

constexpr std::string_view kArgOptions = "BDEFIJLOPQRSWbceilmopw"; // ssh 10.6's getopt string, ':' options

std::optional<uint16_t> port(std::string_view s)
{
    if (s.empty() || s.size() > 5)
        return std::nullopt;
    uint32_t v = 0;
    for (char ch : s) {
        if (ch < '0' || ch > '9')
            return std::nullopt;
        v = v * 10 + static_cast<uint32_t>(ch - '0');
    }
    if (v == 0 || v > 65535)
        return std::nullopt;
    return static_cast<uint16_t>(v);
}

std::string lower(std::string_view s)
{
    std::string out(s);
    for (char &ch : out) {
        if (ch >= 'A' && ch <= 'Z')
            ch = static_cast<char>(ch - 'A' + 'a');
    }
    return out;
}

bool hostChars(std::string_view s)
{
    if (s.empty() || s.size() > 253)
        return false;
    return std::ranges::all_of(s, [](char ch) {
        return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.'
                || ch == '-' || ch == '_' || ch == ':';
    });
}

struct Parsed
{
    std::optional<std::string> host; // the destination's
    std::optional<uint16_t> port;
    std::optional<std::string> hostName;
    bool giveUp = false;
};

// One -o value: "Key=Value", "Key Value", "Key = Value"; keys case-insensitive.
void option(Parsed &p, std::string_view o)
{
    const size_t end = o.find_first_of(" \t=");
    const std::string key = lower(o.substr(0, end));
    std::string_view value = end == std::string_view::npos ? std::string_view{} : o.substr(end);
    auto trim = [](std::string_view &v) {
        while (!v.empty() && (v.front() == ' ' || v.front() == '\t'))
            v.remove_prefix(1);
        while (!v.empty() && (v.back() == ' ' || v.back() == '\t'))
            v.remove_suffix(1);
    };
    trim(value);
    if (!value.empty() && value.front() == '=')
        value.remove_prefix(1);
    trim(value);
    if (key == "port") {
        const auto v = port(value);
        if (!v)
            p.giveUp = true;
        else if (!p.port)
            p.port = v;
    } else if (key == "hostname") {
        if (!p.hostName)
            p.hostName = std::string(value);
    } else if (key == "hostkeyalias") {
        p.giveUp = true;
    }
}

// The destination argument, as ssh splits it.
void destination(Parsed &p, std::string_view d)
{
    if (d.starts_with("ssh://")) {
        d.remove_prefix(6);
        if (const size_t at = d.rfind('@'); at != std::string_view::npos)
            d.remove_prefix(at + 1);
        if (const size_t colon = d.find(':'); colon != std::string_view::npos) {
            const auto v = port(d.substr(colon + 1));
            if (!v) {
                p.giveUp = true;
                return;
            }
            if (!p.port)
                p.port = v;
            d = d.substr(0, colon);
        }
    } else if (const size_t at = d.rfind('@'); at != std::string_view::npos) {
        d.remove_prefix(at + 1);
    }
    p.host = std::string(d);
}

} // namespace

std::optional<Destination> sshDestination(const std::vector<std::string> &argv)
{
    Parsed p;
    bool terminated = false;
    for (size_t i = 1; i < argv.size() && !p.giveUp; ++i) {
        const std::string_view a = argv[i];
        if (terminated || a.size() < 2 || a[0] != '-') {
            if (p.host)
                break; // the command
            destination(p, a);
            continue;
        }
        if (a == "--") {
            terminated = true;
            continue;
        }
        for (size_t j = 1; j < a.size(); ++j) {
            const char opt = a[j];
            if (kArgOptions.find(opt) == std::string_view::npos)
                continue; // a flag
            std::string_view value;
            if (j + 1 < a.size())
                value = a.substr(j + 1);
            else if (i + 1 < argv.size())
                value = argv[++i];
            else
                return std::nullopt; // ssh's usage error
            if (opt == 'p') {
                const auto v = port(value);
                if (!v)
                    return std::nullopt;
                if (!p.port)
                    p.port = v;
            } else if (opt == 'o') {
                option(p, value);
            }
            break;
        }
    }
    if (p.giveUp || !p.host)
        return std::nullopt;
    std::string host = *p.host;
    if (p.hostName) {
        std::string expanded;
        for (size_t i = 0; i < p.hostName->size(); ++i) {
            const char ch = (*p.hostName)[i];
            if (ch != '%') {
                expanded.push_back(ch);
                continue;
            }
            if (++i == p.hostName->size())
                return std::nullopt;
            if ((*p.hostName)[i] == 'h')
                expanded += host;
            else if ((*p.hostName)[i] == '%')
                expanded.push_back('%');
            else
                return std::nullopt; // another token: not followed
        }
        host = expanded;
    }
    if (!hostChars(host))
        return std::nullopt;
    return Destination{ lower(host), p.port.value_or(22) };
}

std::string knownHostsName(const Destination &d)
{
    if (d.port == 22)
        return d.host;
    return "[" + d.host + "]:" + std::to_string(d.port);
}

std::vector<std::string> knownHostsFor(std::string_view file, ByteView hostKey, size_t max, size_t maxField)
{
    std::vector<std::string> out;
    auto field = [](std::string_view &line) {
        while (!line.empty() && (line.front() == ' ' || line.front() == '\t'))
            line.remove_prefix(1);
        const size_t end = std::min(line.find_first_of(" \t"), line.size());
        const std::string_view f = line.substr(0, end);
        line.remove_prefix(end);
        return f;
    };
    while (!file.empty() && out.size() < max) {
        const size_t eol = std::min(file.find('\n'), file.size());
        std::string_view line = file.substr(0, eol);
        file.remove_prefix(std::min(eol + 1, file.size()));
        if (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        const std::string_view names = field(line);
        if (names.empty() || names.front() == '#' || names.front() == '@' || names.size() > maxField)
            continue;
        const std::string_view type = field(line);
        const auto blob = unbase64(field(line));
        if (type.empty() || !blob || !std::ranges::equal(*blob, hostKey))
            continue;
        out.emplace_back(names);
    }
    return out;
}

} // namespace bsecret::proto::ssh
