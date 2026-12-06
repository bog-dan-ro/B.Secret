// SPDX-License-Identifier: GPL-3.0-or-later
// The PIV custody against ReplayTransport: hand-written sessions pin the APDU encodings and the
// refusal paths; tests/apdu/slot82-roundtrip.txt is a recorded session with the real card.
#include "TestUtil.hpp"
#include "Transcript.hpp"
#include "custody/piv/Piv.hpp"

#include <cstdlib>

using namespace bsecret;
using namespace bsecret::test;
using piv::SlotKey;

namespace {

const Bytes kSelect = hex("00a404000ba000000308000010000100");
const Bytes kEmptyVerify = hex("00200080");
const Bytes kVerify123456 = hex("0020008008 313233343536 ffff");
// The P-256 generator, standing in for a card's public key in host-only wraps.
const Bytes kG = hex("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
                     "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");

std::string dataDir()
{
    const char *env = std::getenv("BSECRET_TEST_DATA");
    return env ? env : BSECRET_TEST_DATA_DIR;
}

Event open()
{
    return { Event::Open, {}, {}, false };
}
Event apdu(const Bytes &command, std::string_view response)
{
    return { Event::Exchange, command, hex(response), false };
}
Event close(bool reset)
{
    return { Event::Close, {}, {}, reset };
}

struct Wrapped
{
    SecureBuffer master = secure(vault::kMasterSize, 0x4d);
    vault::VaultId id{};
    vault::Recipient recipient;

    Wrapped()
    {
        SlotKey key{ 0x82, vault::kAlgP256, {} };
        std::ranges::copy(kG, key.point.begin());
        auto r = piv::wrap(key, view("test"), id, master.span().first<crypto::kKeySize>());
        REQUIRE(r);
        recipient = std::move(*r);
    }

    Bytes ephemeral() const
    {
        const ByteView e = vault::parsePiv(recipient)->ephemeralPoint;
        return Bytes(e.begin(), e.end());
    }

    // 00 87 11 82 47 7C 45 82 00 85 41 <ephemeral point> 00, as the spike sent it.
    Bytes generalAuthenticate() const
    {
        Bytes ga = hex("0087118247 7c45 8200 8541");
        const Bytes e = ephemeral();
        ga.insert(ga.end(), e.begin(), e.end());
        ga.push_back(0x00);
        return ga;
    }
};

Errc unwrapError(ReplayTransport &card, const Wrapped &w, std::string_view pin = "123456", int tries = 5)
{
    auto m = piv::unwrap(card, view(pin), tries, w.recipient, w.id);
    REQUIRE_FALSE(m);
    return m.error().code;
}

void checkReplayed(const ReplayTransport &card)
{
    INFO(card.error());
    CHECK(card.error().empty());
    CHECK(card.finished());
}

} // namespace

TEST_CASE("PIN tries: empty VERIFY, no try spent, session left without reset")
{
    struct Case
    {
        const char *sw;
        int tries;
    };
    for (const Case &c : { Case{ "63c5", 5 }, Case{ "63c1", 1 }, Case{ "9000", piv::kPinVerified } }) {
        ReplayTransport card({ open(), apdu(kSelect, "9000"), apdu(kEmptyVerify, c.sw), close(false) });
        auto tries = piv::pinTries(card);
        REQUIRE(tries);
        CHECK(*tries == c.tries);
        checkReplayed(card);
    }
    ReplayTransport blocked({ open(), apdu(kSelect, "9000"), apdu(kEmptyVerify, "6983"), close(false) });
    CHECK(piv::pinTries(blocked).error().code == Errc::PinBlocked);
    checkReplayed(blocked);
}

TEST_CASE("Wrong PIN: VERIFY bytes as the spike's, one VERIFY, no GENERAL AUTHENTICATE, card reset")
{
    Wrapped w;
    ReplayTransport card(
            { open(), apdu(kSelect, "9000"), apdu(kEmptyVerify, "63c5"), apdu(kVerify123456, "63c4"), close(true) });
    auto m = piv::unwrap(card, view("123456"), 5, w.recipient, w.id);
    REQUIRE_FALSE(m);
    CHECK(m.error().code == Errc::PinRefused);
    CHECK(m.error().detail == 4);
    checkReplayed(card);
}

TEST_CASE("The PIN counter changed since the prompt: no VERIFY")
{
    Wrapped w;
    ReplayTransport card({ open(), apdu(kSelect, "9000"), apdu(kEmptyVerify, "63c4"), close(true) });
    CHECK(unwrapError(card, w) == Errc::Policy);
    checkReplayed(card);

    ReplayTransport blocked({ open(), apdu(kSelect, "9000"), apdu(kEmptyVerify, "6983"), close(true) });
    CHECK(unwrapError(blocked, w) == Errc::PinBlocked);
    checkReplayed(blocked);
}

TEST_CASE("GENERAL AUTHENTICATE bytes as the spike's; a bad answer still ends with a reset")
{
    Wrapped w;
    const std::vector<Event> start = { open(), apdu(kSelect, "9000"), apdu(kEmptyVerify, "63c5"),
                                       apdu(kVerify123456, "9000") };
    auto session = [&](Event ga) {
        std::vector<Event> events = start;
        events.push_back(std::move(ga));
        events.push_back(close(true));
        return events;
    };
    ReplayTransport noSecret(session(apdu(w.generalAuthenticate(), "9000")));
    CHECK(unwrapError(noSecret, w) == Errc::Malformed);
    checkReplayed(noSecret);

    ReplayTransport refused(session(apdu(w.generalAuthenticate(), "6a80")));
    auto m = piv::unwrap(refused, view("123456"), 5, w.recipient, w.id);
    REQUIRE_FALSE(m);
    CHECK(m.error().code == Errc::CardStatus);
    CHECK(m.error().detail == 0x6a80);
    checkReplayed(refused);

    ReplayTransport broken(session(apdu(w.generalAuthenticate(), "")));
    CHECK(unwrapError(broken, w) == Errc::Transport);
    checkReplayed(broken);

    // A well-formed answer with the wrong secret: the KEK is wrong, the wrap does not open.
    ReplayTransport wrongSecret(session(apdu(w.generalAuthenticate(), "7c228220" + std::string(64, 'a') + "9000")));
    CHECK(unwrapError(wrongSecret, w) == Errc::AuthFailed);
    checkReplayed(wrongSecret);
}

TEST_CASE("Refused before any APDU: PIN length, slot, ephemeral point off the curve")
{
    Wrapped w;
    ReplayTransport card({});
    CHECK(unwrapError(card, w, "12345") == Errc::Malformed);
    CHECK(unwrapError(card, w, "123456789") == Errc::Malformed);
    for (int slot : { 0x9A, 0x9C, 0x9D, 0x81, 0x96 })
        CHECK(piv::readSlotKey(card, static_cast<uint8_t>(slot)).error().code == Errc::Policy);

    Bytes offCurve = kG;
    offCurve[64] ^= 1;
    vault::Recipient bad{ vault::kTypePivP256, 0,
                          vault::pivPrefix({ 0x82, vault::kAlgP256, kG, offCurve, view("bad") }) };
    bad.body.resize(bad.body.size() + vault::kWrapSize);
    CHECK(piv::unwrap(card, view("123456"), 5, bad, w.id).error().code == Errc::Malformed);

    SlotKey key{ 0x9A, vault::kAlgP256, {} };
    std::ranges::copy(kG, key.point.begin());
    CHECK(piv::wrap(key, view("x"), w.id, w.master.span().first<crypto::kKeySize>()).error().code == Errc::Policy);
    CHECK(card.opened() == 0);
    checkReplayed(card);
}

namespace {

// tests/apdu/slot82-roundtrip.txt, recorded by bsecret-piv-live on the blade (test card, slot 82):
// readSlotKey, pinTries, unwrap, pinTries, with the vault id, recipient, master and PIN it used.
struct Recorded
{
    Transcript t = parseTranscript(readFile(dataDir() + "/slot82-roundtrip.txt"));
    vault::VaultId id{};
    vault::Recipient recipient{ vault::kTypePivP256, 0, t.values["recipient"] };
    SecureBuffer pin = secure(t.values["pin"]);

    Recorded()
    {
        REQUIRE(t.events.size() == 18); // 4 sessions: 4 opens, 10 APDUs, 4 closes
        REQUIRE(t.values["vault_id"].size() == id.size());
        std::ranges::copy(t.values["vault_id"], id.begin());
    }

    // The events of the n-th session (0-based).
    std::vector<Event> session(size_t n) const
    {
        std::vector<Event> out;
        size_t at = 0;
        for (const Event &e : t.events) {
            if (at == n)
                out.push_back(e);
            if (e.kind == Event::Close)
                ++at;
        }
        return out;
    }
};

} // namespace

TEST_CASE("Recorded slot-82 round trip: key, tries, unwrap with reset, PIN not verified after")
{
    Recorded r;
    ReplayTransport card(r.t.events);
    auto key = piv::readSlotKey(card, 0x82);
    REQUIRE(key);
    const auto body = vault::parsePiv(r.recipient);
    REQUIRE(body);
    CHECK(std::ranges::equal(key->point, body->cardPoint));
    CHECK(body->label.size() == 9);

    auto tries = piv::pinTries(card);
    REQUIRE(tries);
    CHECK(*tries == 5);
    auto master = piv::unwrap(card, r.pin.span(), *tries, r.recipient, r.id);
    REQUIRE(master);
    CHECK(std::ranges::equal(master->span(), r.t.values["master"]));
    auto after = piv::pinTries(card);
    REQUIRE(after);
    CHECK(*after == 5);
    checkReplayed(card);
}

TEST_CASE("Recorded unwrap session, tampered: another vault id, or a changed card answer, does not open")
{
    Recorded r;
    vault::VaultId other = r.id;
    other[0] ^= 1;
    ReplayTransport sameCard(r.session(2));
    CHECK(piv::unwrap(sameCard, r.pin.span(), 5, r.recipient, other).error().code == Errc::AuthFailed);
    checkReplayed(sameCard);

    std::vector<Event> events = r.session(2);
    for (Event &e : events) {
        if (e.kind == Event::Exchange && e.command.size() > 1 && e.command[1] == 0x87)
            e.response[4] ^= 0x01; // first byte of the shared secret (7C 22 82 20 <secret>)
    }
    ReplayTransport changed(events);
    CHECK(piv::unwrap(changed, r.pin.span(), 5, r.recipient, r.id).error().code == Errc::AuthFailed);
    checkReplayed(changed);
}
