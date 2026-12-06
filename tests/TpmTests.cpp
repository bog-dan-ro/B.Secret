// SPDX-License-Identifier: GPL-3.0-or-later
// The TPM custody against a software TPM: tests/with-swtpm.sh starts a fresh swtpm and sets
// BSECRET_TPM_TCTI. Without it every case is skipped. Any TCTI that is not swtpm is refused before
// it is used: every wrong PIN here counts against a TPM's dictionary-attack counter, and the last
// case locks the TPM out on purpose.
// doctest runs the cases in file order: the lockout case must stay last.
#include "TestUtil.hpp"
#include "custody/tpm/Tpm.hpp"
#include "vault/Vault.hpp"

#include <cstdlib>
#include <format>
#include <string>

using namespace bsecret;
using bsecret::test::secure;

namespace {

const char *const kTcti = std::getenv("BSECRET_TPM_TCTI");

bool noTpm()
{
    return kTcti == nullptr;
}

std::string tcti()
{
    const std::string t = kTcti ? kTcti : "";
    REQUIRE_MESSAGE(t.starts_with("swtpm:"), "refusing BSECRET_TPM_TCTI '" << t << "': software TPM only");
    return t;
}

template <typename T>
std::string why(const Result<T> &r)
{
    return r ? "ok" : std::format("{} (detail {:#x})", errorText(r.error().code), r.error().detail);
}

crypto::Key key(const SecureBuffer &b)
{
    return b.span().first<crypto::kKeySize>();
}

constexpr std::string_view kPin = "2580";

// A master sealed to the swtpm under kPin (or another PIN).
struct Sealed
{
    SecureBuffer master = secure(vault::kMasterSize, 0x4d);
    vault::VaultId id{};
    vault::Recipient recipient;

    explicit Sealed(std::string_view pin = kPin)
    {
        id[0] = 3;
        auto r = tpm::wrap(tcti(), view(pin), id, key(master));
        REQUIRE_MESSAGE(r, why(r));
        recipient = std::move(*r);
    }

    Result<SecureBuffer> unwrap(std::string_view pin = kPin) const
    {
        return tpm::unwrap(tcti(), view(pin), recipient, id);
    }

    // The offset of a blob's last byte in the recipient body.
    size_t lastByteOf(ByteView blob) const
    {
        return static_cast<size_t>(blob.data() - recipient.body.data()) + blob.size() - 1;
    }
};

Errc unwrapError(const vault::Recipient &r, const vault::VaultId &id, std::string_view pin = kPin)
{
    auto m = tpm::unwrap(tcti(), view(pin), r, id);
    REQUIRE_FALSE(m);
    return m.error().code;
}

} // namespace

TEST_CASE("Round trip: the right PIN unseals the KEK and opens the master" * doctest::skip(noTpm()))
{
    const Sealed s;
    CHECK(s.recipient.type == vault::kTypeTpm);
    CHECK(s.recipient.flags == 0);
    REQUIRE(checkRecipient(s.recipient));
    const auto body = vault::parseTpm(s.recipient);
    REQUIRE(body);
    CHECK(tpm::validBlobs(*body));
    MESSAGE("TPM2B_PUBLIC ", body->publicArea.size(), " bytes, TPM2B_PRIVATE ", body->privateArea.size(),
            " bytes, body ", s.recipient.body.size(), " bytes");
    auto m = s.unwrap();
    REQUIRE_MESSAGE(m, why(m));
    CHECK(crypto::equal(m->span(), s.master.span()));

    // The TPM drops trailing zero bytes of an authValue (Tpm.hpp): "2580\0\0" is the same PIN.
    using namespace std::string_view_literals;
    auto zeros = s.unwrap("2580\0\0"sv);
    REQUIRE_MESSAGE(zeros, why(zeros));
    CHECK(crypto::equal(zeros->span(), s.master.span()));
}

TEST_CASE("PIN lengths: 1 and 32 bytes work; 0 and 33 refused before the TPM" * doctest::skip(noTpm()))
{
    for (const std::string &pin : { std::string("7"), std::string(32, 'p') }) {
        const Sealed s(pin);
        auto m = s.unwrap(pin);
        REQUIRE_MESSAGE(m, why(m));
        CHECK(crypto::equal(m->span(), s.master.span()));
    }
    const Sealed s;
    const SecureBuffer master = secure(vault::kMasterSize, 0x4d);
    for (const std::string &pin : { std::string(), std::string(33, 'p') }) {
        auto w = tpm::wrap(tcti(), view(pin), s.id, key(master));
        REQUIRE_FALSE(w);
        CHECK(w.error().code == Errc::Malformed);
        CHECK(unwrapError(s.recipient, s.id, pin) == Errc::Malformed);
    }
}

TEST_CASE("Wrong PIN: PinRefused; the right PIN still opens" * doctest::skip(noTpm()))
{
    const Sealed s;
    CHECK(unwrapError(s.recipient, s.id, "2581") == Errc::PinRefused);
    auto m = s.unwrap();
    REQUIRE_MESSAGE(m, why(m));
    CHECK(crypto::equal(m->span(), s.master.span()));
}

TEST_CASE("Changed blobs or wrap: AuthFailed or Malformed" * doctest::skip(noTpm()))
{
    const Sealed s;
    const auto body = vault::parseTpm(s.recipient);
    REQUIRE(body);
    struct Change
    {
        const char *what;
        size_t offset;
        Errc want;
    };
    const Change changes[] = {
        { "public: last byte of unique", s.lastByteOf(body->publicArea), Errc::AuthFailed },
        { "private: last byte of the encrypted sensitive", s.lastByteOf(body->privateArea), Errc::AuthFailed },
        { "private: TPM2B size", s.lastByteOf(body->privateArea.first(1)), Errc::Malformed },
        { "public: TPM2B size", s.lastByteOf(body->publicArea.first(1)), Errc::Malformed },
        { "wrapped master", s.recipient.body.size() - 1, Errc::AuthFailed },
    };
    for (const Change &c : changes) {
        INFO(c.what);
        vault::Recipient r = s.recipient;
        r.body[c.offset] ^= 0x01;
        CHECK(unwrapError(r, s.id) == c.want);
    }
    vault::Recipient pcrs = s.recipient;
    pcrs.body[s.lastByteOf(body->privateArea) + 1] = 1; // the pcrs byte
    CHECK(checkRecipient(pcrs).error().code == Errc::Malformed);
    CHECK(unwrapError(pcrs, s.id) == Errc::NotFound);
}

TEST_CASE("Another vault id: AuthFailed" * doctest::skip(noTpm()))
{
    const Sealed s;
    vault::VaultId other = s.id;
    other[15] ^= 1;
    CHECK(unwrapError(s.recipient, other) == Errc::AuthFailed);
}

TEST_CASE("A type 3 recipient through the vault file" * doctest::skip(noTpm()))
{
    const Sealed s;
    vault::Vault v = vault::newVault();
    auto r = tpm::wrap(tcti(), view(kPin), v.id, key(s.master));
    REQUIRE_MESSAGE(r, why(r));
    v.recipients.push_back(std::move(*r));
    vault::Entry entry;
    entry.owner = { 'a' };
    REQUIRE(vault::putSecret(v, key(s.master), std::move(entry), view("value")));
    auto file = vault::writeVault(v, key(s.master));
    REQUIRE(file);

    auto outer = vault::readOuter(*file);
    REQUIRE_MESSAGE(outer, why(outer));
    REQUIRE(outer->recipients.size() == 1);
    auto m = tpm::unwrap(tcti(), view(kPin), outer->recipients[0], outer->header.id);
    REQUIRE_MESSAGE(m, why(m));
    auto opened = vault::openVault(*file, key(*m));
    REQUIRE_MESSAGE(opened, why(opened));
    REQUIRE(opened->entries.size() == 1);
    auto value = vault::getSecret(*opened, key(*m), view("a"), opened->entries[0].id);
    REQUIRE(value);
    CHECK(text(value->span()) == "value");
}

TEST_CASE("validBlobs: each blob must unmarshal and use its bytes exactly" * doctest::skip(noTpm()))
{
    const Sealed s;
    const auto body = vault::parseTpm(s.recipient);
    REQUIRE(body);
    CHECK(tpm::validBlobs(*body));
    CHECK_FALSE(tpm::validBlobs({ body->publicArea.first(body->publicArea.size() - 1), body->privateArea }));
    CHECK_FALSE(tpm::validBlobs({ body->publicArea, body->privateArea.first(body->privateArea.size() - 1) }));
    Bytes longer(body->privateArea.begin(), body->privateArea.end());
    longer.push_back(0);
    CHECK_FALSE(tpm::validBlobs({ body->publicArea, longer }));
}

// Last: it leaves the swtpm in lockout (1000 s by default).
TEST_CASE("Lockout: wrong PINs until PinBlocked, then the right PIN is blocked too" * doctest::skip(noTpm()))
{
    const Sealed s;
    int refused = 0;
    Errc last = Errc::PinRefused;
    for (int i = 0; i < 8 && last == Errc::PinRefused; ++i) {
        last = unwrapError(s.recipient, s.id, "0000");
        refused += last == Errc::PinRefused;
    }
    MESSAGE("wrong PINs refused before the lockout: ", refused);
    CHECK(last == Errc::PinBlocked);
    CHECK(refused >= 1);
    CHECK(refused <= 3); // swtpm's default maxTries; one wrong PIN was spent by an earlier case
    CHECK(unwrapError(s.recipient, s.id) == Errc::PinBlocked);
}
