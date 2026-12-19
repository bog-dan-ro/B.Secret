// SPDX-License-Identifier: GPL-3.0-or-later
// B.Secret as the session's SSH agent, the core's half (handoff 05, B; docs/ssh-agent.md). The broker
// turns the agent protocol into SshIdentities and SshSign; this signs with the card's PIV AUTH key (slot
// 9A) after a consent prompt that names the program, the account and the host:
//  - the host key is the one the server proved it holds: its session-bind signature over the session id,
//    verified here, and the session id ssh asks to sign must be that one;
//  - the host name is the one ssh's command line names, shown only when known_hosts says that name has
//    this key (hashed entries included); otherwise the prompt shows the key's fingerprint;
//  - only logins (a userauth publickey request) are signed;
//  - the card PIN is kept while the vault is unlocked (A3), else asked with the consent; the card is reset
//    after every signature, so it is never left verified for other PC/SC clients.
#include "Core.hpp"

#include "base/Audit.hpp"
#include "custody/piv/Piv.hpp"
#include "proto/SshAgent.hpp"

#include <algorithm>

namespace bsecret::core {

namespace {

namespace ssh = proto::ssh;

constexpr std::string_view kKeyLabel = "PIV AUTH";

bool sameBytes(ByteView a, ByteView b)
{
    return std::ranges::equal(a, b);
}

// The session-bind: the server's signature over the session id, under the host key ssh reports.
bool bindVerified(ByteView hostKey, ByteView sessionId, ByteView signature)
{
    const auto key = ssh::parsePublicKey(hostKey);
    const auto sig = ssh::parseSignature(signature);
    if (!key || !sig || sessionId.empty())
        return false;
    using Type = ssh::PublicKey::Type;
    switch (key->type) {
    case Type::Ed25519:
        return sig->algorithm == "ssh-ed25519" && sig->payload.size() == 64
                && crypto::ed25519Verify(key->key.first<32>(), sessionId, sig->payload.first<64>());
    case Type::EcdsaP256:
        return sig->algorithm == "ecdsa-sha2-nistp256"
                && crypto::ecdsaVerify(crypto::Curve::P256, key->key, sessionId, sig->r, sig->s);
    case Type::EcdsaP384:
        return sig->algorithm == "ecdsa-sha2-nistp384"
                && crypto::ecdsaVerify(crypto::Curve::P384, key->key, sessionId, sig->r, sig->s);
    case Type::EcdsaP521:
        return sig->algorithm == "ecdsa-sha2-nistp521"
                && crypto::ecdsaVerify(crypto::Curve::P521, key->key, sessionId, sig->r, sig->s);
    case Type::Rsa:
        return (sig->algorithm == "rsa-sha2-256" || sig->algorithm == "rsa-sha2-512")
                && crypto::rsaVerify(key->n, key->e, sig->algorithm == "rsa-sha2-512", sessionId, sig->payload);
    }
    return false;
}

std::string fingerprint(ByteView hostKey)
{
    std::array<uint8_t, crypto::kSha256Size> digest;
    crypto::sha256(digest, hostKey);
    return "SHA256:" + ssh::base64(digest, false);
}

bool equalNoCase(std::string_view a, std::string_view b)
{
    return a.size() == b.size() && std::ranges::equal(a, b, [](char x, char y) {
               auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; };
               return lower(x) == lower(y);
           });
}

// One hashed known_hosts name, "|1|base64(salt)|base64(HMAC-SHA1(salt, name))".
bool hashedName(std::string_view entry, std::string_view name)
{
    entry.remove_prefix(3);
    const size_t bar = entry.find('|');
    if (bar == std::string_view::npos)
        return false;
    const auto salt = ssh::unbase64(entry.substr(0, bar));
    const auto hash = ssh::unbase64(entry.substr(bar + 1));
    if (!salt || !hash || salt->size() != crypto::kSha1Size || hash->size() != crypto::kSha1Size)
        return false;
    std::array<uint8_t, crypto::kSha1Size> mac;
    crypto::hmacSha1(mac, *salt, view(name));
    return crypto::equal(mac, *hash);
}

// Whether a known_hosts line (its host-name field) names name: an exact name or a hashed one, and no
// exact negation. Wildcard patterns confirm nothing.
bool lineNames(std::string_view field, std::string_view name)
{
    bool named = false;
    while (!field.empty()) {
        const size_t comma = std::min(field.find(','), field.size());
        const std::string_view entry = field.substr(0, comma);
        field.remove_prefix(std::min(comma + 1, field.size()));
        if (entry.starts_with("|1|")) {
            named = named || hashedName(entry, name);
        } else if (entry.starts_with('!')) {
            if (equalNoCase(entry.substr(1), name))
                return false;
        } else if (entry.find_first_of("*?") == std::string_view::npos && equalNoCase(entry, name)) {
            named = true;
        }
    }
    return named;
}

bool confirmed(const std::vector<std::string_view> &fields, std::string_view name)
{
    return !name.empty() && std::ranges::any_of(fields, [&](std::string_view f) { return lineNames(f, name); });
}

Result<SecureBuffer> copied(ByteView bytes)
{
    auto out = secureArena().allocate(bytes.size());
    if (out)
        std::ranges::copy(bytes, out->data());
    return out;
}

} // namespace

Result<ByteView> Core::sshIdentities(const proto::Header &h)
{
    proto::SshIdentitiesReply out;
    Bytes blob;
    if (m_custodies.card) {
        if (auto key = piv::readAuthKey(*m_custodies.card)) { // no card, or no P-384 key in 9A: no identity
            blob = ssh::p384KeyBlob(key->point);
            out.keys.push_back({ blob, kKeyLabel });
        }
    }
    return proto::encodeReply(m_reply.span(), proto::Op::SshIdentities, h.id, out);
}

// One audit line per request: the program, its starter, the account, the host (its name or fingerprint),
// the decision; never the PIN.
Result<ByteView> Core::sshSign(const proto::Peer &peer, const proto::Header &h, const proto::SshSignRequest &r)
{
    m_decision = nullptr;
    std::string target = "-";
    std::string user = "-";
    if (const auto auth = ssh::parseUserAuth(r.data))
        user = std::string(auth->user);
    auto reply = sign(peer, h, r, target);
    audit::event("ssh-sign",
                 { { "exe", peer.exe },
                   { "starter", peer.parent.exe.empty() ? "-" : peer.parent.exe },
                   { "user", user },
                   { "host", target },
                   { "decision", m_decision ? m_decision : "-" },
                   { "result", reply ? "ok" : audit::errorName(reply.error().code) } });
    return reply;
}

Result<ByteView> Core::sign(const proto::Peer &peer, const proto::Header &h, const proto::SshSignRequest &r,
                            std::string &target)
{
    // Everything that needs no card first: a request that fails here never reaches it.
    const auto auth = ssh::parseUserAuth(r.data);
    if (!auth || auth->service != "ssh-connection" || !sameBytes(auth->key, r.key) || auth->user.size() > 255)
        return fail(Errc::Unsupported); // only logins are signed
    if (r.hostKey.empty() || !sameBytes(auth->sessionId, r.sessionId)
        || (!auth->hostKey.empty() && !sameBytes(auth->hostKey, r.hostKey))
        || !bindVerified(r.hostKey, r.sessionId, r.bindSignature))
        return fail(Errc::Policy); // no session-bind, or one that does not hold
    const std::string print = fingerprint(r.hostKey);
    const std::string_view host = confirmed(r.knownHosts, r.destination) ? r.destination : std::string_view{};
    target = host.empty() ? print : std::string(host);
    if (!m_custodies.card)
        return fail(Errc::NotFound);
    piv::ApduTransport &card = *m_custodies.card;
    auto key = piv::readAuthKey(card);
    if (!key)
        return std::unexpected(key.error());
    if (!sameBytes(ssh::p384KeyBlob(key->point), r.key))
        return fail(Errc::NotFound); // not a key this agent offers

    std::array<uint8_t, crypto::kSha384Size> digest;
    crypto::sha384(digest, r.data);
    auto grant = std::pair{ Bytes(peer.owner.begin(), peer.owner.end()), Bytes(r.hostKey.begin(), r.hostKey.end()) };
    for (;;) {
        auto tries = piv::pinTries(card);
        if (!tries)
            return std::unexpected(tries.error());
        if (*tries == 1)
            m_cardPin.reset(); // a kept PIN that turned stale must not block the card: ask
        const bool askPin = m_cardPin.size() == 0;
        proto::Consent consent = proto::Consent::AllowOnce;
        ByteView pin = m_cardPin.span();
        m_decision = "granted"; // "until lock", given earlier
        if (askPin || !m_sshGrants.contains(grant)) {
            const proto::SshSignPrompt prompt{ peer.exe,
                                               peer.parent.exe,
                                               peer.parent.name,
                                               auth->user,
                                               host,
                                               print,
                                               kKeyLabel,
                                               askPin,
                                               static_cast<int16_t>(*tries),
                                               !locked() };
            auto answer = m_prompter->ask(prompt);
            if (!answer)
                return std::unexpected(answer.error());
            const auto &a = std::get<proto::SshAnswer>(*answer);
            if (a.consent == proto::Consent::Deny) {
                m_decision = "denied";
                m_prompter->wipe();
                return fail(Errc::Policy);
            }
            consent = a.consent;
            m_decision = consent == proto::Consent::AllowUntilLock && !locked() ? "until-lock" : "once";
            if (askPin)
                pin = a.pin;
        }
        auto der = piv::signAuth(card, pin, *tries, digest);
        if (der && askPin && !locked()) {
            if (auto kept = copied(pin))
                m_cardPin = std::move(*kept);
        }
        m_prompter->wipe();
        if (!der) {
            if (der.error().code == Errc::PinRefused || (askPin && der.error().code == Errc::Malformed)) {
                m_cardPin.reset(); // wrong (or stale): ask again, with the tries now left
                continue;
            }
            return std::unexpected(der.error());
        }
        if (consent == proto::Consent::AllowUntilLock && !locked())
            m_sshGrants.insert(std::move(grant));
        const auto signature = ssh::p384SignatureBlob(*der);
        if (!signature)
            return fail(Errc::Malformed);
        return proto::encodeReply(m_reply.span(), proto::Op::SshSign, h.id, proto::SshSignReply{ *signature });
    }
}

} // namespace bsecret::core
