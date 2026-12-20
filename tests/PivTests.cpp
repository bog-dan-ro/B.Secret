// SPDX-License-Identifier: GPL-3.0-or-later
// The PIV custody against ReplayTransport: hand-written sessions pin the APDU encodings and the
// refusal paths; tests/apdu/slot83-p384-roundtrip.txt is a recorded session with the real card (a
// P-384 key in slot 83 of the test card).
#include "TestUtil.hpp"
#include "Transcript.hpp"
#include "custody/piv/Piv.hpp"

#include <cstdlib>
#include <format>

using namespace bsecret;
using namespace bsecret::test;
using piv::SlotKey;

namespace {

const Bytes kSelect = hex("00a404000ba000000308000010000100");
const Bytes kEmptyVerify = hex("00200080");
const Bytes kVerify123456 = hex("0020008008 313233343536 ffff");
// The P-384 generator, standing in for a card's public key in host-only wraps.
const Bytes kG =
        hex("04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
            "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f");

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
        SlotKey key{ 0x82, vault::kAlgP384, {} };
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

    // 00 87 14 82 67 7C 65 82 00 85 61 <ephemeral point> 00: the spike's command with P-384 lengths.
    Bytes generalAuthenticate() const
    {
        Bytes ga = hex("0087148267 7c65 8200 8561");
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

TEST_CASE("GENERAL AUTHENTICATE bytes (P-384); a bad answer still ends with a reset")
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
    ReplayTransport wrongSecret(session(apdu(w.generalAuthenticate(), "7c328230" + std::string(96, 'a') + "9000")));
    CHECK(unwrapError(wrongSecret, w) == Errc::AuthFailed);
    checkReplayed(wrongSecret);

    // A P-256-sized secret (32 bytes) from the card: refused, not used.
    ReplayTransport shortSecret(session(apdu(w.generalAuthenticate(), "7c228220" + std::string(64, 'a') + "9000")));
    CHECK(unwrapError(shortSecret, w) == Errc::Malformed);
    checkReplayed(shortSecret);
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
    offCurve[96] ^= 1;
    vault::Recipient bad{ vault::kTypePivP384, 0,
                          vault::pivPrefix({ 0x82, vault::kAlgP384, kG, offCurve, view("bad") }) };
    bad.body.resize(bad.body.size() + vault::kWrapSize);
    CHECK(piv::unwrap(card, view("123456"), 5, bad, w.id).error().code == Errc::Malformed);

    SlotKey key{ 0x9A, vault::kAlgP384, {} };
    std::ranges::copy(kG, key.point.begin());
    CHECK(piv::wrap(key, view("x"), w.id, w.master.span().first<crypto::kKeySize>()).error().code == Errc::Policy);
    CHECK(card.opened() == 0);
    checkReplayed(card);
}

TEST_CASE("Slot key: a P-384 key is read; a P-256 key is refused (retired)")
{
    const Bytes getMetadata = hex("00f70083");
    // 01 01 <alg> | 04 L { 86 L <point> }
    std::string p384 = "010114 0463 8661";
    for (uint8_t b : kG)
        p384 += std::format("{:02x}", b);
    ReplayTransport card({ open(), apdu(kSelect, "9000"), apdu(getMetadata, p384 + "9000"), close(false) });
    auto key = piv::readSlotKey(card, 0x83);
    REQUIRE(key);
    CHECK(key->alg == vault::kAlgP384);
    CHECK(std::ranges::equal(key->point, kG));
    checkReplayed(card);

    const std::string p256 = "010111 0443 8641 04" + std::string(128, '1');
    ReplayTransport old({ open(), apdu(kSelect, "9000"), apdu(getMetadata, p256 + "9000"), close(false) });
    auto refused = piv::readSlotKey(old, 0x83);
    REQUIRE_FALSE(refused);
    CHECK(refused.error().code == Errc::Unsupported);
    CHECK(refused.error().detail == 0x11);
    checkReplayed(old);
}

TEST_CASE("Retired slots (the manager's CardInfo): one session, GET METADATA 82..95, no PIN, no reset")
{
    // 82: P-384; 83: P-256; 84: empty (metadata without an algorithm); 85: algorithm 0; 86..8C absent (6A88);
    // 8D..95 not on this card (6A86).
    std::vector<Event> events{ open(), apdu(kSelect, "9000") };
    for (unsigned slot = 0x82; slot <= 0x95; ++slot) {
        const Bytes get = hex(std::format("00f700{:02x}", slot));
        if (slot == 0x82)
            events.push_back(apdu(get, "010114 02020200 9000"));
        else if (slot == 0x83)
            events.push_back(apdu(get, "010111 9000"));
        else if (slot == 0x84)
            events.push_back(apdu(get, "02020200 9000"));
        else if (slot == 0x85)
            events.push_back(apdu(get, "010100 9000"));
        else
            events.push_back(apdu(get, slot <= 0x8C ? "6a88" : "6a86"));
    }
    events.push_back(close(false));
    ReplayTransport card(events);
    auto slots = piv::retiredSlots(card);
    REQUIRE(slots);
    REQUIRE(slots->size() == 2);
    CHECK((*slots)[0].slot == 0x82);
    CHECK((*slots)[0].alg == 0x14);
    CHECK((*slots)[1].slot == 0x83);
    CHECK((*slots)[1].alg == 0x11);
    checkReplayed(card);

    // Another status word ends the listing with CardStatus; the session still ends (no reset).
    ReplayTransport odd({ open(), apdu(kSelect, "9000"), apdu(hex("00f70082"), "6d00"), close(false) });
    auto refused = piv::retiredSlots(odd);
    REQUIRE_FALSE(refused);
    CHECK(refused.error().code == Errc::CardStatus);
    CHECK(refused.error().detail == 0x6D00);
    checkReplayed(odd);
    // Not a PIV card: SELECT fails.
    ReplayTransport other({ open(), apdu(kSelect, "6a82"), close(false) });
    CHECK(piv::retiredSlots(other).error().code == Errc::CardStatus);
    checkReplayed(other);
}

TEST_CASE("Recorded retired slots of the test card (bsecret-piv-live --slots): 82 P-256, 83 P-384, the rest empty")
{
    // PivApplet answers an empty slot's GET METADATA without an algorithm, and 8D..95 with 6A86.
    const Transcript t = parseTranscript(readFile(dataDir() + "/retired-slots.txt"));
    ReplayTransport card(t.events);
    auto slots = piv::retiredSlots(card);
    REQUIRE(slots);
    REQUIRE(slots->size() == 2);
    CHECK((*slots)[0].slot == 0x82);
    CHECK((*slots)[0].alg == 0x11);
    CHECK((*slots)[1].slot == 0x83);
    CHECK((*slots)[1].alg == vault::kAlgP384);
    checkReplayed(card);
}

namespace {

// tests/apdu/slot83-p384-roundtrip.txt, recorded by bsecret-piv-live on the blade (test card, slot 83):
// readSlotKey, pinTries, unwrap, pinTries, with the vault id, recipient, master and PIN it used.
struct Recorded
{
    Transcript t = parseTranscript(readFile(dataDir() + "/slot83-p384-roundtrip.txt"));
    vault::VaultId id{};
    vault::Recipient recipient{ vault::kTypePivP384, 0, t.values["recipient"] };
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

TEST_CASE("Recorded slot-83 (P-384) round trip: key, tries, unwrap with reset, PIN not verified after")
{
    Recorded r;
    ReplayTransport card(r.t.events);
    auto key = piv::readSlotKey(card, 0x83);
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
            e.response[4] ^= 0x01; // first byte of the shared secret (7C 32 82 30 <secret>)
    }
    ReplayTransport changed(events);
    CHECK(piv::unwrap(changed, r.pin.span(), 5, r.recipient, r.id).error().code == Errc::AuthFailed);
    checkReplayed(changed);
}

namespace {

// 00 87 14 9A 36 7C 34 82 00 81 30 <digest> 00: GENERAL AUTHENTICATE signing a SHA-384 digest with 9A.
Bytes signCommand(ByteView digest)
{
    Bytes ga = hex("0087149a36 7c34 8200 8130");
    ga.insert(ga.end(), digest.begin(), digest.end());
    ga.push_back(0x00);
    return ga;
}

std::array<uint8_t, crypto::kSha384Size> digestOf(std::string_view message)
{
    std::array<uint8_t, crypto::kSha384Size> d;
    crypto::sha384(d, view(message));
    return d;
}

} // namespace

TEST_CASE("Recorded slot-9A (P-384) signature: key, tries, VERIFY, signature, reset; replayed exactly")
{
    const Transcript t = parseTranscript(readFile(dataDir() + "/slot9a-p384-sign.txt"));
    ReplayTransport card(t.events);
    auto key = piv::readAuthKey(card);
    REQUIRE(key);
    CHECK(Bytes(key->point.begin(), key->point.end()) == t.values.at("point"));
    auto tries = piv::pinTries(card);
    REQUIRE(tries);
    CHECK(*tries == 5);
    const Bytes &message = t.values.at("message");
    std::array<uint8_t, crypto::kSha384Size> digest;
    crypto::sha384(digest, message);
    auto der = piv::signAuth(card, t.values.at("pin"), *tries, digest);
    REQUIRE(der);
    CHECK(*der == t.values.at("signature"));
    CHECK(piv::pinTries(card).value_or(0) == 5); // not left verified
    checkReplayed(card);
}

TEST_CASE("signAuth refusals: wrong PIN, counter moved, card errors, bad answers; always a reset")
{
    const auto d = digestOf("x");
    const Bytes ga = signCommand(d);
    {
        ReplayTransport card({ open(), apdu(kSelect, "9000"), apdu(kEmptyVerify, "63c5"), apdu(kVerify123456, "63c4"),
                               close(true) });
        auto r = piv::signAuth(card, view("123456"), 5, d);
        REQUIRE_FALSE(r);
        CHECK(r.error().code == Errc::PinRefused);
        CHECK(r.error().detail == 4);
        checkReplayed(card);
    }
    {
        ReplayTransport card({ open(), apdu(kSelect, "9000"), apdu(kEmptyVerify, "63c3"), close(true) });
        CHECK(piv::signAuth(card, view("123456"), 5, d).error().code == Errc::Policy); // no VERIFY
        checkReplayed(card);
    }
    {
        ReplayTransport card({ open(), apdu(kSelect, "9000"), apdu(kEmptyVerify, "63c5"), apdu(kVerify123456, "9000"),
                               apdu(ga, "6982"), close(true) });
        auto r = piv::signAuth(card, view("123456"), 5, d);
        CHECK(r.error().code == Errc::CardStatus);
        CHECK(r.error().detail == 0x6982);
        checkReplayed(card);
    }
    for (const char *answer : { "9000", "7c0482009000",
                                "7c03810100"
                                "9000",
                                "7c0282009000" }) {
        ReplayTransport card({ open(), apdu(kSelect, "9000"), apdu(kEmptyVerify, "63c5"), apdu(kVerify123456, "9000"),
                               apdu(ga, answer), close(true) });
        INFO(answer);
        CHECK(piv::signAuth(card, view("123456"), 5, d).error().code == Errc::Malformed);
        checkReplayed(card);
    }
    {
        ReplayTransport card({ open(), apdu(kSelect, "9000"), apdu(kEmptyVerify, "6983"), close(true) });
        CHECK(piv::signAuth(card, view("123456"), 5, d).error().code == Errc::PinBlocked);
        checkReplayed(card);
    }
    ReplayTransport none({});
    CHECK(piv::signAuth(none, view("12345"), 5, d).error().code == Errc::Malformed); // before any APDU
    CHECK(piv::signAuth(none, view("123456789"), 5, d).error().code == Errc::Malformed);
    CHECK(none.opened() == 0);
}

TEST_CASE("The 9A key: GET METADATA of 9A; a P-256 key there is Unsupported; retired-slot reads still refuse 9A")
{
    const Transcript t = parseTranscript(readFile(dataDir() + "/slot9a-p384-sign.txt"));
    std::vector<Event> first(t.events.begin(), t.events.begin() + 4); // open, SELECT, GET METADATA 9A, close
    ReplayTransport card(first);
    CHECK(piv::readAuthKey(card));
    checkReplayed(card);
    ReplayTransport p256({ open(), apdu(kSelect, "9000"), apdu(hex("00f7009a"), "010111 9000"), close(false) });
    auto r = piv::readAuthKey(p256);
    REQUIRE_FALSE(r);
    CHECK(r.error().code == Errc::Unsupported);
    ReplayTransport none({});
    CHECK(piv::readSlotKey(none, piv::kAuthSlot).error().code == Errc::Policy);
    CHECK(none.opened() == 0);
}
