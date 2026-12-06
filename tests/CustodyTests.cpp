// SPDX-License-Identifier: GPL-3.0-or-later
#include "TestUtil.hpp"
#include "custody/Passphrase.hpp"
#include "custody/Recovery.hpp"

using namespace bsecret;
using namespace bsecret::custody;
using bsecret::test::secure;

namespace {

crypto::Key key(const SecureBuffer &b)
{
    return b.span().first<crypto::kKeySize>();
}

std::string str(const SecureBuffer &b)
{
    return text(b.span());
}

} // namespace

TEST_CASE("Recovery key text: RFC 4648 base32 in groups of four")
{
    const SecureBuffer k = secure(test::hex("000102030405060708090a0b0c0d0e0f"));
    auto t = formatRecoveryKey(k.span());
    REQUIRE(t);
    CHECK(str(*t) == "AAAQ-EAYE-AUDA-OCAJ-BIFQ-YDIO-B4");
    auto back = parseRecoveryKey(view("aaaq eaye-auda-ocaj-bifq-ydio-b4"));
    REQUIRE(back);
    CHECK(crypto::equal(back->span(), k.span()));

    const SecureBuffer ones = secure(kRecoveryKeySize, 0xff);
    CHECK(str(*formatRecoveryKey(ones.span())) == "7777-7777-7777-7777-7777-7777-74");

    CHECK(parseRecoveryKey(view("AAAQ-EAYE-AUDA-OCAJ-BIFQ-YDIO-B")).error().code == Errc::Malformed); // 25
    CHECK(parseRecoveryKey(view("AAAQ-EAYE-AUDA-OCAJ-BIFQ-YDIO-B4A")).error().code == Errc::Malformed); // 27
    CHECK(parseRecoveryKey(view("AAAQ-EAYE-AUDA-OCAJ-BIFQ-YDIO-B1")).error().code == Errc::Malformed); // '1'
    CHECK(parseRecoveryKey(view("AAAQ-EAYE-AUDA-OCAJ-BIFQ-YDIO-B5")).error().code == Errc::Malformed); // pad bits
}

TEST_CASE("Recovery recipient: right key opens, wrong key and other vault refused")
{
    const SecureBuffer master = secure(vault::kMasterSize, 0x4d);
    auto k = newRecoveryKey();
    REQUIRE(k);
    vault::VaultId id{};
    id[0] = 7;
    auto r = recoveryRecipient(k->span(), id, key(master));
    REQUIRE(r);
    CHECK(r->type == vault::kTypeRecovery);
    CHECK(r->body.size() == crypto::kSaltSize + vault::kWrapSize);
    auto m = recoveryUnwrap(k->span(), *r, id);
    REQUIRE(m);
    CHECK(crypto::equal(m->span(), master.span()));

    const SecureBuffer wrong = secure(kRecoveryKeySize, 0);
    CHECK(recoveryUnwrap(wrong.span(), *r, id).error().code == Errc::AuthFailed);
    vault::VaultId other = id;
    other[15] ^= 1;
    CHECK(recoveryUnwrap(k->span(), *r, other).error().code == Errc::AuthFailed);
    CHECK(recoveryUnwrap(view("short"), *r, id).error().code == Errc::Malformed);
}

TEST_CASE("Passphrase recipient: Argon2id parameters stored, wrong passphrase refused")
{
    const SecureBuffer master = secure(vault::kMasterSize, 0x4d);
    vault::VaultId id{};
    const Argon2Params tiny{ 1, 8 }; // the format's minimum: keeps the test fast on the blade
    auto r = passphraseRecipient(view("correct horse"), tiny, id, key(master));
    REQUIRE(r);
    const auto body = vault::parsePassphrase(*r);
    REQUIRE(body);
    CHECK(body->ops == 1);
    CHECK(body->memKiB == 8);
    auto m = passphraseUnwrap(view("correct horse"), *r, id);
    REQUIRE(m);
    CHECK(crypto::equal(m->span(), master.span()));
    CHECK(passphraseUnwrap(view("correct horsf"), *r, id).error().code == Errc::AuthFailed);

    CHECK(passphraseRecipient(view("p"), { 0, 8 }, id, key(master)).error().code == Errc::Malformed);
    CHECK(passphraseRecipient(view("p"), { 17, 8 }, id, key(master)).error().code == Errc::Malformed);
    CHECK(passphraseRecipient(view("p"), { 1, 4 }, id, key(master)).error().code == Errc::Malformed);
}
