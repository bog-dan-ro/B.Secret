// SPDX-License-Identifier: GPL-3.0-or-later
// B.Secret's SSH agent in the core (handoff 05, B): SshIdentities and SshSign against a fake card with real
// keys, session-binds signed by real host keys of every type, and a fake B.QS answering the sign prompt.
// What is checked: the prompt names the program, the account and a host known_hosts confirms (else the
// fingerprint); nothing that fails a host-only check reaches the card or a prompt; the PIN is kept only while
// the vault is unlocked; "until lock" is per program and host; the card is reset after every signature.
#include "CoreRig.hpp"
#include "FakeCard.hpp"
#include "proto/SshAgent.hpp"
#include "custody/piv/Piv.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rsa.h>
#include <sodium.h>

using namespace bsecret;
using namespace bsecret::proto;
using namespace bsecret::test;
namespace ssh = bsecret::proto::ssh;

namespace {

const Who kSsh{ "exe:/usr/bin/ssh", "/usr/bin/ssh", geteuid(), { "/usr/bin/bash", "bash" }, {} };
const Who kGit{ "exe:/usr/bin/git", "/usr/bin/git", geteuid(), { "/usr/bin/bash", "bash" }, {} };

void put32(Bytes &b, uint32_t v)
{
    for (int shift : { 24, 16, 8, 0 })
        b.push_back(static_cast<uint8_t>(v >> shift));
}
void putString(Bytes &b, ByteView s)
{
    put32(b, static_cast<uint32_t>(s.size()));
    b.insert(b.end(), s.begin(), s.end());
}
void putString(Bytes &b, std::string_view s)
{
    putString(b, view(s));
}
void putMpint(Bytes &b, ByteView v)
{
    Bytes m;
    if (!v.empty() && (v[0] & 0x80))
        m.push_back(0);
    m.insert(m.end(), v.begin(), v.end());
    putString(b, m);
}

struct PkeyFree
{
    void operator()(EVP_PKEY *p) const { EVP_PKEY_free(p); }
};
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;

Bytes digestSign(EVP_PKEY *key, const EVP_MD *md, ByteView message)
{
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    size_t n = 0;
    REQUIRE(EVP_DigestSignInit(ctx.get(), nullptr, md, nullptr, key) > 0);
    REQUIRE(EVP_DigestSign(ctx.get(), nullptr, &n, message.data(), message.size()) > 0);
    Bytes sig(n);
    REQUIRE(EVP_DigestSign(ctx.get(), sig.data(), &n, message.data(), message.size()) > 0);
    sig.resize(n);
    return sig;
}

Bytes bn(const BIGNUM *v)
{
    Bytes out(static_cast<size_t>(BN_num_bytes(v)));
    BN_bn2bin(v, out.data());
    return out;
}

// A server: its host key blob and how it signs the session id.
struct Host
{
    enum Kind { Ed25519, P256, Rsa256, Rsa512, RsaSha1 } kind = Ed25519;
    Bytes blob;
    std::array<uint8_t, crypto_sign_SECRETKEYBYTES> edSecret{};
    std::shared_ptr<EVP_PKEY> key;

    static Host make(Kind kind)
    {
        Host h;
        h.kind = kind;
        if (kind == Ed25519) {
            uint8_t pk[crypto_sign_PUBLICKEYBYTES];
            REQUIRE(sodium_init() >= 0);
            crypto_sign_keypair(pk, h.edSecret.data());
            putString(h.blob, "ssh-ed25519");
            putString(h.blob, ByteView(pk, sizeof pk));
        } else if (kind == P256) {
            char curve[] = "prime256v1"; // not EVP_EC_gen, a macro that casts the name's const away
            h.key.reset(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", curve), EVP_PKEY_free);
            uint8_t point[65];
            size_t n = 0;
            REQUIRE(EVP_PKEY_get_octet_string_param(h.key.get(), OSSL_PKEY_PARAM_PUB_KEY, point, sizeof point, &n));
            putString(h.blob, "ecdsa-sha2-nistp256");
            putString(h.blob, "nistp256");
            putString(h.blob, ByteView(point, n));
        } else {
            static std::shared_ptr<EVP_PKEY> rsa(EVP_RSA_gen(2048), EVP_PKEY_free); // once: slow on the blade
            h.key = rsa;
            BIGNUM *n = nullptr, *e = nullptr;
            REQUIRE(EVP_PKEY_get_bn_param(rsa.get(), OSSL_PKEY_PARAM_RSA_N, &n));
            REQUIRE(EVP_PKEY_get_bn_param(rsa.get(), OSSL_PKEY_PARAM_RSA_E, &e));
            putString(h.blob, "ssh-rsa");
            putMpint(h.blob, bn(e));
            putMpint(h.blob, bn(n));
            BN_free(n);
            BN_free(e);
        }
        return h;
    }

    Bytes signature(ByteView sessionId) const
    {
        Bytes out;
        if (kind == Ed25519) {
            uint8_t sig[crypto_sign_BYTES];
            crypto_sign_detached(sig, nullptr, sessionId.data(), sessionId.size(), edSecret.data());
            putString(out, "ssh-ed25519");
            putString(out, ByteView(sig, sizeof sig));
        } else if (kind == P256) {
            const Bytes der = digestSign(key.get(), EVP_sha256(), sessionId);
            const uint8_t *p = der.data();
            std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> sig(
                    d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(der.size())), ECDSA_SIG_free);
            REQUIRE(sig);
            Bytes rs;
            putMpint(rs, bn(ECDSA_SIG_get0_r(sig.get())));
            putMpint(rs, bn(ECDSA_SIG_get0_s(sig.get())));
            putString(out, "ecdsa-sha2-nistp256");
            putString(out, rs);
        } else {
            const EVP_MD *md = kind == Rsa512 ? EVP_sha512() : kind == RsaSha1 ? EVP_sha1() : EVP_sha256();
            putString(out, kind == Rsa512 ? "rsa-sha2-512" : kind == RsaSha1 ? "ssh-rsa" : "rsa-sha2-256");
            putString(out, digestSign(key.get(), md, sessionId));
        }
        return out;
    }
};

// One login as ssh would ask for it: the session-bind it sent and the userauth request to sign.
struct Login
{
    Host host = Host::make(Host::Ed25519);
    Bytes sessionId = Bytes(32, 0x5a);
    Bytes bindSignature;
    Bytes data;
    Bytes key;
    std::string destination;
    std::vector<std::string> known;

    Login(const FakeCard &card, std::string_view user = "bogdan", Host h = Host::make(Host::Ed25519))
        : host(std::move(h)), key(ssh::p384KeyBlob(card.authPoint))
    {
        randombytes_buf(sessionId.data(), sessionId.size());
        bindSignature = host.signature(sessionId);
        putString(data, sessionId);
        data.push_back(50);
        putString(data, user);
        putString(data, "ssh-connection");
        putString(data, "publickey-hostbound-v00@openssh.com");
        data.push_back(1);
        putString(data, "ecdsa-sha2-nistp384");
        putString(data, key);
        putString(data, host.blob);
    }

    SshSignRequest request() const
    {
        SshSignRequest r;
        r.key = key;
        r.data = data;
        r.hostKey = host.blob;
        r.sessionId = sessionId;
        r.bindSignature = bindSignature;
        r.destination = destination;
        for (const std::string &k : known)
            r.knownHosts.push_back(k);
        return r;
    }

    std::string fingerprint() const
    {
        std::array<uint8_t, crypto::kSha256Size> d;
        crypto::sha256(d, host.blob);
        return "SHA256:" + ssh::base64(d, false);
    }
};

std::string hashedName(std::string_view name)
{
    uint8_t salt[20], mac[20];
    randombytes_buf(salt, sizeof salt);
    unsigned n = 0;
    HMAC(EVP_sha1(), salt, sizeof salt, reinterpret_cast<const uint8_t *>(name.data()), name.size(), mac, &n);
    return "|1|" + ssh::base64(ByteView(salt, sizeof salt)) + "|" + ssh::base64(ByteView(mac, sizeof mac));
}

// The signature verifies over what ssh asked to sign, under the card's 9A key.
void checkSignature(const DecodedReply &reply, const Login &login, const FakeCard &card)
{
    REQUIRE_FALSE(reply.status);
    const auto blob = std::get<SshSignReply>(reply.body).signature;
    const auto sig = ssh::parseSignature(blob);
    REQUIRE(sig);
    CHECK(sig->algorithm == "ecdsa-sha2-nistp384");
    CHECK(crypto::ecdsaVerify(crypto::Curve::P384, card.authPoint, login.data, sig->r, sig->s));
}

} // namespace

TEST_CASE("SSH identities: the card's 9A key, ecdsa-sha2-nistp384 'PIV AUTH'; none without a card or key")
{
    FakeCard card;
    Rig rig(false, &card);
    const auto r = rig.call(SshIdentitiesRequest{}, kSsh);
    REQUIRE_FALSE(r.status);
    const auto &keys = std::get<SshIdentitiesReply>(r.body).keys;
    REQUIRE(keys.size() == 1);
    CHECK(Bytes(keys[0].blob.begin(), keys[0].blob.end()) == ssh::p384KeyBlob(card.authPoint));
    CHECK(keys[0].comment == "PIV AUTH");
    CHECK(card.verifies == 0);
    card.present = false;
    CHECK(std::get<SshIdentitiesReply>(rig.call(SshIdentitiesRequest{}, kSsh).body).keys.empty());
    card.present = true;
    card.authKey = false;
    CHECK(std::get<SshIdentitiesReply>(rig.call(SshIdentitiesRequest{}, kSsh).body).keys.empty());
    Rig noReader(false);
    CHECK(std::get<SshIdentitiesReply>(noReader.call(SshIdentitiesRequest{}, kSsh).body).keys.empty());
    CHECK(rig.bqs->seen().empty());
}

TEST_CASE("SSH sign without a vault: consent and PIN in one prompt, a valid signature, reset, PIN not kept")
{
    FakeCard card;
    Rig rig(false, &card);
    const Login login(card);
    rig.bqs->answer({ consent(Consent::AllowOnce, "123456") });
    checkSignature(rig.call(login.request(), kSsh), login, card);
    const auto seen = rig.bqs->seen(1);
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].type == kSshSignPrompt);
    CHECK(seen[0].exe == "/usr/bin/ssh");
    CHECK(seen[0].starter == "/usr/bin/bash");
    CHECK(seen[0].starterName == "bash");
    CHECK(seen[0].user == "bogdan");
    CHECK(seen[0].host.empty()); // known_hosts confirmed nothing
    CHECK(seen[0].fingerprint == login.fingerprint());
    CHECK(seen[0].key == "PIV AUTH");
    CHECK(seen[0].askPin);
    CHECK(seen[0].tries == 5);
    CHECK_FALSE(seen[0].untilLock); // no vault: nothing lasts until a lock
    CHECK_FALSE(card.verified);
    CHECK(card.signatures == 1);

    rig.bqs->clear();
    rig.bqs->answer({ consent(Consent::AllowUntilLock, "123456") }); // not offered: counts as once
    checkSignature(rig.call(login.request(), kSsh), login, card);
    CHECK(rig.bqs->seen(1)[0].askPin); // asked again: not kept without an unlocked vault
    rig.bqs->clear();
    rig.bqs->answer({ consent(Consent::AllowOnce, "123456") });
    checkSignature(rig.call(login.request(), kSsh), login, card);
    CHECK(rig.bqs->seen(1).size() == 1); // and no standing grant either
    CHECK(card.verifies == 3);
}

TEST_CASE("The host name only when known_hosts confirms it: exact, hashed, with a port; else the fingerprint")
{
    FakeCard card;
    Rig rig(false, &card);
    struct Case
    {
        std::string destination;
        std::vector<std::string> known;
        bool shown;
    };
    const std::vector<Case> cases = {
        { "blade", { "blade" }, true },
        { "blade", { "other,Blade" }, true }, // case-insensitive, any entry of the field
        { "blade", { "other", hashedName("blade") }, true },
        { "[127.0.0.1]:2222", { hashedName("[127.0.0.1]:2222") }, true },
        { "127.0.0.1", { hashedName("[127.0.0.1]:2222") }, false }, // another port
        { "blade", { hashedName("other") }, false },
        { "blade", { "*" }, false }, // patterns confirm nothing
        { "blade", { "blad?" }, false },
        { "blade", { "blade,!blade" }, false },
        { "", { "blade" }, false }, // the command line named no host
        { "blade", {}, false }, // no line with this host key
    };
    for (const Case &c : cases) {
        INFO(c.destination, " ", c.known.empty() ? "" : c.known[0]);
        Login login(card);
        login.destination = c.destination;
        login.known = c.known;
        rig.bqs->clear();
        rig.bqs->answer({ consent(Consent::Deny) });
        CHECK(rig.callError(login.request(), kSsh) == Errc::Policy);
        const auto seen = rig.bqs->seen(1);
        REQUIRE(seen.size() == 1);
        CHECK(seen[0].host == (c.shown ? c.destination : std::string()));
        CHECK(seen[0].fingerprint == login.fingerprint());
    }
    CHECK(card.verifies == 0); // Deny spends nothing
}

TEST_CASE("Refused before the card and before any prompt: no or a false session-bind, not a login")
{
    FakeCard card;
    Rig rig(false, &card);
    const Login login(card);
    auto r = login.request();
    r.hostKey = {};
    CHECK(rig.callError(r, kSsh) == Errc::Policy); // no session-bind

    r = login.request();
    Bytes forged = login.bindSignature;
    forged[forged.size() - 1] ^= 1;
    r.bindSignature = forged;
    CHECK(rig.callError(r, kSsh) == Errc::Policy);

    const Login other(card);
    r = login.request();
    r.sessionId = other.sessionId; // bound to another session
    r.bindSignature = other.bindSignature;
    CHECK(rig.callError(r, kSsh) == Errc::Policy);

    r = login.request();
    const Bytes otherBind = other.host.signature(login.sessionId); // requests are views: kept here
    r.hostKey = other.host.blob; // a bind by another server than the one in the request
    r.bindSignature = otherBind;
    CHECK(rig.callError(r, kSsh) == Errc::Policy);

    r = login.request();
    const Bytes sshsig = { 'S', 'S', 'H', 'S', 'I', 'G' };
    r.data = sshsig; // ssh-keygen -Y sign: not a login
    CHECK(rig.callError(r, kSsh) == Errc::Unsupported);

    r = login.request();
    const Bytes otherKey = ssh::p384KeyBlob(card.kmPoint);
    r.key = otherKey; // a key the request does not log in with
    CHECK(rig.callError(r, kSsh) == Errc::Unsupported);

    CHECK(card.opens == 0);
    CHECK(rig.bqs->seen().empty());

    // A key this agent does not hold: after reading the card's, before any prompt or PIN.
    FakeCard otherCard;
    const Login foreign(otherCard);
    CHECK(rig.callError(foreign.request(), kSsh) == Errc::NotFound);
    CHECK(card.verifies == 0);
    CHECK(rig.bqs->seen().empty());
}

TEST_CASE("The session-bind of every host key type verifies; ssh-rsa (SHA-1) does not")
{
    FakeCard card;
    Rig rig(false, &card);
    for (Host::Kind kind : { Host::Ed25519, Host::P256, Host::Rsa256, Host::Rsa512 }) {
        INFO(static_cast<int>(kind));
        const Login login(card, "u", Host::make(kind));
        rig.bqs->clear();
        rig.bqs->answer({ consent(Consent::Deny) });
        CHECK(rig.callError(login.request(), kSsh) == Errc::Policy);
        CHECK(rig.bqs->seen(1).size() == 1); // the prompt: the bind held
    }
    const Login sha1(card, "u", Host::make(Host::RsaSha1));
    rig.bqs->clear();
    CHECK(rig.callError(sha1.request(), kSsh) == Errc::Policy);
    CHECK(rig.bqs->seen().empty());
}

TEST_CASE("A wrong PIN asks again with the tries left; the right one signs and restores the counter")
{
    FakeCard card;
    Rig rig(false, &card);
    const Login login(card);
    rig.bqs->answer({ consent(Consent::AllowOnce, "111111"), consent(Consent::AllowOnce, "123456") });
    checkSignature(rig.call(login.request(), kSsh), login, card);
    const auto seen = rig.bqs->seen(2);
    REQUIRE(seen.size() == 2);
    CHECK(seen[0].tries == 5);
    CHECK(seen[1].tries == 4);
    CHECK(card.tries == 5);
    rig.bqs->clear();
    rig.bqs->answer({ consent(Consent::AllowOnce, "111111"), consent(Consent::Deny) });
    CHECK(rig.callError(login.request(), kSsh) == Errc::Policy);
    CHECK(card.tries == 4);
}

TEST_CASE("Vault unlocked: the PIN typed once is kept until Lock; 'until lock' is per program and host")
{
    FakeCard card;
    Rig rig(true, &card);
    rig.unlock();
    const Login login(card);
    rig.bqs->answer({ consent(Consent::AllowUntilLock, "123456") });
    checkSignature(rig.call(login.request(), kSsh), login, card);
    auto seen = rig.bqs->seen(1);
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].askPin);
    CHECK(seen[0].untilLock);

    rig.bqs->clear();
    checkSignature(rig.call(login.request(), kSsh), login, card); // granted, the PIN kept: no prompt
    CHECK(rig.bqs->seen().empty());
    CHECK(card.verifies == 2);
    CHECK_FALSE(card.verified);

    rig.bqs->answer({ consent(Consent::AllowOnce) }); // another program: asked, but not for the PIN
    checkSignature(rig.call(login.request(), kGit), login, card);
    seen = rig.bqs->seen(1);
    REQUIRE(seen.size() == 1);
    CHECK_FALSE(seen[0].askPin);
    CHECK(seen[0].exe == "/usr/bin/git");

    rig.bqs->clear();
    const Login elsewhere(card); // another host key
    rig.bqs->answer({ consent(Consent::AllowOnce) });
    checkSignature(rig.call(elsewhere.request(), kSsh), elsewhere, card);
    CHECK(rig.bqs->seen(1).size() == 1);

    rig.bqs->clear();
    REQUIRE_FALSE(rig.call(LockRequest{}).status);
    rig.bqs->seen(1); // the State note
    rig.bqs->clear();
    rig.bqs->answer({ consent(Consent::AllowOnce, "123456") });
    checkSignature(rig.call(login.request(), kSsh), login, card); // the grant and the PIN went with the lock
    seen = rig.bqs->seen(1);
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].askPin);
    CHECK_FALSE(seen[0].untilLock);
}

TEST_CASE("A kept PIN the card refuses costs one try and is asked for; it is never used on the last try")
{
    FakeCard card;
    Rig rig(true, &card);
    rig.unlock();
    const Login login(card);
    rig.bqs->answer({ consent(Consent::AllowUntilLock, "123456") });
    checkSignature(rig.call(login.request(), kSsh), login, card);
    rig.bqs->clear();

    card.pin = "654321"; // changed elsewhere
    rig.bqs->answer({ consent(Consent::AllowOnce, "654321") });
    checkSignature(rig.call(login.request(), kSsh), login, card);
    auto seen = rig.bqs->seen(1);
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].askPin);
    CHECK(seen[0].tries == 4); // the kept PIN's one VERIFY
    rig.bqs->clear();

    card.tries = 1; // someone else's wrong PINs
    rig.bqs->answer({ consent(Consent::AllowOnce, "654321") });
    checkSignature(rig.call(login.request(), kSsh), login, card);
    seen = rig.bqs->seen(1);
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].askPin); // the grant stands, but the last try is the user's
    CHECK(seen[0].tries == 1);
}

TEST_CASE("Opened with the card: the unlock's PIN signs, with no PIN prompt")
{
    FakeCard card;
    Rig rig(false, &card);
    vault::Vault v = vault::newVault();
    piv::SlotKey key{ 0x82, vault::kAlgP384, card.kmPoint };
    auto recipient = piv::wrap(key, view("card"), v.id, test::key(rig.vault.master));
    REQUIRE(recipient);
    v.recipients.push_back(std::move(*recipient));
    auto bytes = vault::writeVault(v, test::key(rig.vault.master));
    REQUIRE(bytes);
    REQUIRE(vault::writeVaultFile(rig.vault.dir, *bytes));

    rig.bqs->answer({ pin("123456") });
    REQUIRE_FALSE(rig.call(UnlockRequest{}).status);
    rig.bqs->seen(2);
    rig.bqs->clear();
    const Login login(card);
    rig.bqs->answer({ consent(Consent::AllowOnce) });
    checkSignature(rig.call(login.request(), kSsh), login, card);
    const auto seen = rig.bqs->seen(1);
    REQUIRE(seen.size() == 1);
    CHECK_FALSE(seen[0].askPin);
    CHECK(seen[0].untilLock);
    CHECK(card.verifies == 2); // the unlock's and the signature's
}

TEST_CASE("The card's custody removed (a new master) while the card opened the vault: its PIN still signs, and taking "
          "the card out still locks")
{
    FakeCard card;
    Rig rig(false, &card);
    vault::Vault v = vault::newVault();
    piv::SlotKey key{ 0x82, vault::kAlgP384, card.kmPoint };
    auto onCard = piv::wrap(key, view("card"), v.id, test::key(rig.vault.master));
    auto recovery = custody::recoveryRecipient(rig.vault.recoveryKey.span(), v.id, test::key(rig.vault.master));
    REQUIRE(onCard);
    REQUIRE(recovery);
    v.recipients.push_back(std::move(*onCard));
    v.recipients.push_back(std::move(*recovery));
    auto bytes = vault::writeVault(v, test::key(rig.vault.master));
    REQUIRE(bytes);
    REQUIRE(vault::writeVaultFile(rig.vault.dir, *bytes));
    rig.bqs->answer({ pin("123456") });
    REQUIRE_FALSE(rig.call(UnlockRequest{}).status);
    REQUIRE(rig.core->watchingCard());

    // The manager removes the card's custody: ManagerAccess, ConfirmCustody, the recovery key retyped.
    const Who manager{
        "exe:/usr/bin/bsecret-manager", "/usr/bin/bsecret-manager", geteuid(), {}, {}, 0x4d49, identity::Clean::Yes
    };
    rig.bqs->launched(0x4d49, std::string(kManagerExe));
    rig.bqs->answer({ consent(Consent::AllowOnce), consent(Consent::AllowOnce), pin(rig.vault.recoveryText) });
    REQUIRE_FALSE(rig.call(CustodySetRequest{ { { kCustodyKeep, 1, 0, {} } } }, manager).status);
    CHECK(rig.core->watchingCard()); // opened by the card: still watched until the next lock

    rig.bqs->clear();
    const Login login(card);
    rig.bqs->answer({ consent(Consent::AllowOnce) });
    checkSignature(rig.call(login.request(), kSsh), login, card);
    const auto seen = rig.bqs->seen(1);
    REQUIRE(seen.size() == 1);
    CHECK_FALSE(seen[0].askPin); // the unlock's PIN, still kept

    card.present = false;
    rig.core->checkCard();
    CHECK(rig.core->locked());
}

TEST_CASE("The PIN changed from the manager while the card opened the vault: the kept copy follows, no PIN asked")
{
    FakeCard card;
    Rig rig(false, &card);
    vault::Vault v = vault::newVault();
    piv::SlotKey key{ 0x82, vault::kAlgP384, card.kmPoint };
    auto onCard = piv::wrap(key, view("card"), v.id, test::key(rig.vault.master));
    REQUIRE(onCard);
    v.recipients.push_back(std::move(*onCard));
    auto bytes = vault::writeVault(v, test::key(rig.vault.master));
    REQUIRE(bytes);
    REQUIRE(vault::writeVaultFile(rig.vault.dir, *bytes));
    rig.bqs->answer({ pin("123456") });
    REQUIRE_FALSE(rig.call(UnlockRequest{}).status);

    const Who manager{
        "exe:/usr/bin/bsecret-manager", "/usr/bin/bsecret-manager", geteuid(), {}, {}, 0x4d4b, identity::Clean::Yes
    };
    rig.bqs->launched(0x4d4b, std::string(kManagerExe));
    rig.bqs->answer({ pin("123456"), pin("97531864") }); // CardSecret: the current PIN, the new one
    REQUIRE_FALSE(rig.call(CardPinRequest{ CardAction::ChangePin }, manager).status);
    REQUIRE(card.pin == "97531864");

    rig.bqs->clear();
    const Login login(card);
    rig.bqs->answer({ consent(Consent::AllowOnce) });
    checkSignature(rig.call(login.request(), kSsh), login, card);
    const auto seen = rig.bqs->seen(1);
    REQUIRE(seen.size() == 1);
    CHECK_FALSE(seen[0].askPin); // the kept PIN is the new one
    CHECK(card.tries == FakeCard::kMaxTries); // never tried with the old one

    // The PUK changed: the kept PIN stays as it is.
    rig.bqs->answer({ pin("12345678"), pin("86420975") });
    REQUIRE_FALSE(rig.call(CardPinRequest{ CardAction::ChangePuk }, manager).status);
    rig.bqs->clear();
    rig.bqs->answer({ consent(Consent::AllowOnce) });
    checkSignature(rig.call(login.request(), kSsh), login, card);
    CHECK_FALSE(rig.bqs->seen(1)[0].askPin);
}
