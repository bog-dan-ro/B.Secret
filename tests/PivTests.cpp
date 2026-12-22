// SPDX-License-Identifier: GPL-3.0-or-later
// The PIV custody against ReplayTransport: hand-written sessions pin the APDU encodings and the
// refusal paths; tests/apdu/slot83-p384-roundtrip.txt is a recorded session with the real card (a
// P-384 key in slot 83 of the test card); the manager's card operations against the test card's recorded sessions too.
#include "TestUtil.hpp"
#include "Transcript.hpp"
#include "custody/piv/Piv.hpp"

#include <cstdlib>
#include <format>
#include <map>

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

namespace {

// GET METADATA of a reference.
Bytes getMetadata(unsigned ref)
{
    return hex(std::format("00f700{:02x}", ref));
}

// The card state's session up to the slots, PivApplet-shaped: PIN 63C5, PUK by its empty VERIFY (63C3), 9B with its
// algorithm and no default flag.
std::vector<Event> stateStart()
{
    return { open(),
             apdu(kSelect, "9000"),
             apdu(kEmptyVerify, "63c5"),
             apdu(getMetadata(0x81), "050101 060103 9000"),
             apdu(hex("00200081"), "63c3"),
             apdu(getMetadata(0x9B), "010103 02020100 030100 9000") };
}

} // namespace

TEST_CASE("Card state (CardInfo): one session, no PIN spent, no reset; every slot the card has, empty ones with 0")
{
    // 9A: P-384; 9C: absent (6A86); 9D: P-256; 9E: empty (6A88, as a YubiKey); 82: empty (no algorithm, as
    // PivApplet); 83: algorithm 0; 84..8C: empty; 8D..95: 6A86.
    std::vector<Event> events = stateStart();
    events.push_back(apdu(getMetadata(0x9A), "010114 9000"));
    events.push_back(apdu(getMetadata(0x9C), "6a86"));
    events.push_back(apdu(getMetadata(0x9D), "010111 9000"));
    events.push_back(apdu(getMetadata(0x9E), "6a88"));
    for (unsigned slot = 0x82; slot <= 0x95; ++slot) {
        if (slot == 0x82)
            events.push_back(apdu(getMetadata(slot), "02020100 030100 9000"));
        else if (slot == 0x83)
            events.push_back(apdu(getMetadata(slot), "010100 9000"));
        else
            events.push_back(apdu(getMetadata(slot), slot <= 0x8C ? "020201000301009000" : "6a86"));
    }
    events.push_back(close(false));
    ReplayTransport card(events);
    auto state = piv::cardState(card);
    REQUIRE(state);
    CHECK(state->pinTries == 5);
    CHECK(state->pukTries == 3);
    CHECK(state->keyAlg == 0x03);
    CHECK_FALSE(state->keyDefault);
    REQUIRE(state->slots.size() == 3 + 11);
    CHECK((state->slots[0].slot == 0x9A && state->slots[0].alg == 0x14));
    CHECK((state->slots[1].slot == 0x9D && state->slots[1].alg == 0x11));
    CHECK((state->slots[2].slot == 0x9E && state->slots[2].alg == 0));
    CHECK((state->slots[3].slot == 0x82 && state->slots[3].alg == 0));
    CHECK((state->slots[4].slot == 0x83 && state->slots[4].alg == 0));
    CHECK(state->slots.back().slot == 0x8C);
    checkReplayed(card);

    // A YubiKey: the PUK's tries in its metadata (total, left), so no VERIFY of the PUK; a default flag on 9B; a PIN
    // left verified by another client gives no count.
    std::vector<Event> yubi{ open(), apdu(kSelect, "9000"), apdu(kEmptyVerify, "9000"),
                             apdu(getMetadata(0x81), "050101 06020302 9000"),
                             apdu(getMetadata(0x9B), "01010c 050101 9000") };
    for (const unsigned slot : { 0x9Au, 0x9Cu, 0x9Du, 0x9Eu })
        yubi.push_back(apdu(getMetadata(slot), "6a88"));
    for (unsigned slot = 0x82; slot <= 0x95; ++slot)
        yubi.push_back(apdu(getMetadata(slot), "6a88"));
    yubi.push_back(close(false));
    ReplayTransport key(yubi);
    auto y = piv::cardState(key);
    REQUIRE(y);
    CHECK(y->pinTries == piv::kTriesUnknown);
    CHECK(y->pukTries == 2);
    CHECK(y->keyAlg == 0x0C);
    CHECK(y->keyDefault == std::optional(true));
    CHECK(y->slots.size() == 24);
    checkReplayed(key);

    // No count for the PUK at all (no tag 06 pair, no VERIFY of it): unknown. A blocked PIN: 0.
    std::vector<Event> silent{ open(),
                               apdu(kSelect, "9000"),
                               apdu(kEmptyVerify, "6983"),
                               apdu(getMetadata(0x81), "6a86"),
                               apdu(hex("00200081"), "6a86"),
                               apdu(getMetadata(0x9B), "6a86") };
    for (const unsigned slot : { 0x9Au, 0x9Cu, 0x9Du, 0x9Eu })
        silent.push_back(apdu(getMetadata(slot), "6a86"));
    for (unsigned slot = 0x82; slot <= 0x95; ++slot)
        silent.push_back(apdu(getMetadata(slot), "6a86"));
    silent.push_back(close(false));
    ReplayTransport quiet(silent);
    auto q = piv::cardState(quiet);
    REQUIRE(q);
    CHECK(q->pinTries == 0);
    CHECK(q->pukTries == piv::kTriesUnknown);
    CHECK(q->keyAlg == 0);
    CHECK(q->slots.empty());
    checkReplayed(quiet);

    // Another status word ends it with CardStatus (the session still ends, no reset); not a PIV card: SELECT fails.
    std::vector<Event> odd = stateStart();
    odd.push_back(apdu(getMetadata(0x9A), "6d00"));
    odd.push_back(close(false));
    ReplayTransport oddCard(odd);
    auto refused = piv::cardState(oddCard);
    REQUIRE_FALSE(refused);
    CHECK(refused.error().code == Errc::CardStatus);
    CHECK(refused.error().detail == 0x6D00);
    checkReplayed(oddCard);
    ReplayTransport other({ open(), apdu(kSelect, "6a82"), close(false) });
    CHECK(piv::cardState(other).error().code == Errc::CardStatus);
    checkReplayed(other);
}

TEST_CASE("Recorded card state of the test card (bsecret-piv-live --info): tries 5/3, 3DES, 9A/9C P-384, 82 P-256")
{
    // PivApplet 0.9.0: GET METADATA 80/81 tag 06 is the total, its empty VERIFY of the PUK the count; 9B has no
    // default flag; an empty slot's metadata has no algorithm; 8D..95 answer 6A86.
    const Transcript t = parseTranscript(readFile(dataDir() + "/card-info.txt"));
    ReplayTransport card(t.events);
    auto state = piv::cardState(card);
    REQUIRE(state);
    CHECK(state->pinTries == 5);
    CHECK(state->pukTries == 3);
    CHECK(state->keyAlg == piv::kAlg3Des);
    CHECK_FALSE(state->keyDefault);
    std::map<uint8_t, uint8_t> algs;
    for (const piv::SlotAlg &s : state->slots)
        algs[s.slot] = s.alg;
    CHECK(algs.size() == 4 + 11); // 9A..9E without 9B, 82..8C
    CHECK(algs[0x9A] == 0x14);
    CHECK(algs[0x9C] == 0x14);
    CHECK(algs[0x9D] == 0x11);
    CHECK(algs[0x9E] == 0);
    CHECK(algs[0x82] == 0x11);
    CHECK(algs[0x83] == 0x14);
    CHECK(algs[0x84] == 0);
    CHECK_FALSE(algs.contains(0x8D));
    checkReplayed(card);
}

TEST_CASE("Recorded PIN change and back (bsecret-piv-live --pin): tries 5 throughout, two CHANGE REFERENCE DATA")
{
    const Transcript t = parseTranscript(readFile(dataDir() + "/change-pin.txt"));
    const Bytes &value = t.values.at("value"), &temporary = t.values.at("temporary");
    ReplayTransport card(t.events);
    CHECK(piv::pinTries(card).value_or(-9) == 5);
    REQUIRE(piv::changePin(card, piv::PinChange::Pin, value, temporary, 5));
    CHECK(piv::pinTries(card).value_or(-9) == 5);
    REQUIRE(piv::changePin(card, piv::PinChange::Pin, temporary, value, 5));
    CHECK(piv::pinTries(card).value_or(-9) == 5);
    checkReplayed(card);
}

TEST_CASE("Recorded PUK change and back (bsecret-piv-live --puk): PivApplet's PUK count from its empty VERIFY")
{
    const Transcript t = parseTranscript(readFile(dataDir() + "/change-puk.txt"));
    const Bytes &value = t.values.at("value"), &temporary = t.values.at("temporary");
    ReplayTransport card(t.events);
    CHECK(piv::pukTries(card).value_or(-9) == 3);
    REQUIRE(piv::changePin(card, piv::PinChange::Puk, value, temporary, 3));
    CHECK(piv::pukTries(card).value_or(-9) == 3);
    REQUIRE(piv::changePin(card, piv::PinChange::Puk, temporary, value, 3));
    CHECK(piv::pukTries(card).value_or(-9) == 3);
    checkReplayed(card);
}

TEST_CASE("Recorded unblock (bsecret-piv-live --unblock): RESET RETRY COUNTER with the PUK and the same PIN")
{
    const Transcript t = parseTranscript(readFile(dataDir() + "/unblock-pin.txt"));
    ReplayTransport card(t.events);
    CHECK(piv::pukTries(card).value_or(-9) == 3);
    CHECK(piv::pinTries(card).value_or(-9) == 5);
    REQUIRE(piv::changePin(card, piv::PinChange::Unblock, t.values.at("puk"), t.values.at("pin"), 3));
    CHECK(piv::pinTries(card).value_or(-9) == 5);
    CHECK(piv::pukTries(card).value_or(-9) == 3);
    checkReplayed(card);
}

TEST_CASE("Recorded key generation in slot 85 (bsecret-piv-live --generate 85): 9B both ways, P-384, the same point")
{
    const Transcript t = parseTranscript(readFile(dataDir() + "/generate-85.txt"));
    const Bytes &key = t.values.at("key"), &challenge = t.values.at("challenge"), &point = t.values.at("point");
    ReplayTransport card(t.events);
    const uint8_t refs[] = { piv::kManagementKey, 0x85 };
    auto algs = piv::algorithms(card, refs);
    REQUIRE(algs);
    CHECK(*algs == std::vector<uint8_t>{ piv::kAlg3Des, 0 });
    auto made = piv::generate(card, 0x85, piv::kAlg3Des, key, challenge);
    REQUIRE(made);
    CHECK(Bytes(made->point.begin(), made->point.end()) == point);
    auto read = piv::readSlotKey(card, 0x85);
    REQUIRE(read);
    CHECK(read->point == made->point);
    checkReplayed(card);

    // The card's own answers, checked apart from the code under test: its witness decrypts (factory 3DES key) to what
    // the second GENERAL AUTHENTICATE sent, and its proof is our challenge encrypted.
    Bytes witness, sentWitness, proof;
    for (size_t i = 0; i < t.events.size(); ++i) {
        const Event &e = t.events[i];
        if (e.kind != Event::Exchange || e.command.size() < 4 || e.command[1] != 0x87)
            continue;
        if (e.command.size() == 10)
            witness = Bytes(e.response.begin() + 4, e.response.begin() + 12); // 7C 0A 80 08 <8>
        else {
            sentWitness = Bytes(e.command.begin() + 9, e.command.begin() + 17); // ... 7C 14 80 08 <8> 81 08 <8>
            proof = Bytes(e.response.begin() + 4, e.response.begin() + 12); // 7C 0A 82 08 <8>
        }
    }
    std::array<uint8_t, 8> plain, sealed;
    REQUIRE(crypto::blockCipher(crypto::BlockCipher::TripleDes, false, key, witness, plain));
    CHECK(Bytes(plain.begin(), plain.end()) == sentWitness);
    REQUIRE(crypto::blockCipher(crypto::BlockCipher::TripleDes, true, key, challenge, sealed));
    CHECK(Bytes(sealed.begin(), sealed.end()) == proof);
}

TEST_CASE("Algorithms of key references and the PUK's tries: one session each, no reset")
{
    ReplayTransport card({ open(), apdu(kSelect, "9000"), apdu(getMetadata(0x9B), "010103 9000"),
                           apdu(getMetadata(0x84), "02020100 9000"), close(false) });
    const uint8_t refs[] = { 0x9B, 0x84 };
    auto algs = piv::algorithms(card, refs);
    REQUIRE(algs);
    CHECK(*algs == std::vector<uint8_t>{ 0x03, 0x00 });
    checkReplayed(card);
    ReplayTransport absent({ open(), apdu(kSelect, "9000"), apdu(getMetadata(0x9B), "010103 9000"),
                             apdu(getMetadata(0x8D), "6a86"), close(false) });
    const uint8_t far[] = { 0x9B, 0x8D };
    auto none = piv::algorithms(absent, far);
    REQUIRE_FALSE(none);
    CHECK(none.error().code == Errc::CardStatus);
    CHECK(none.error().detail == 0x6A86);
    checkReplayed(absent);

    ReplayTransport puk({ open(), apdu(kSelect, "9000"), apdu(getMetadata(0x81), "050101 060103 9000"),
                          apdu(hex("00200081"), "63c2"), close(false) });
    CHECK(piv::pukTries(puk).value_or(-9) == 2);
    checkReplayed(puk);
    ReplayTransport reset({ open(), close(true) });
    CHECK(piv::resetCard(reset));
    checkReplayed(reset);
}

namespace {

// 00 24 00 ref 10 <current, FF-padded to 8> <next, FF-padded to 8>; 00 2C 00 80 10 for an unblock.
Bytes changeCommand(std::string_view ins, std::string_view ref, std::string_view current, std::string_view next)
{
    const auto padded = [](std::string_view v) {
        std::string h;
        for (char c : v)
            h += std::format("{:02x}", static_cast<uint8_t>(c));
        return h + std::string(2 * (8 - v.size()), 'f');
    };
    return hex(std::string("00") + std::string(ins) + "00" + std::string(ref) + "10" + padded(current) + padded(next));
}

} // namespace

TEST_CASE("Change PIN, change PUK, unblock: the tries checked, one command, never retried, always a reset")
{
    const Bytes pinChange = changeCommand("24", "80", "123456", "24681357");
    ReplayTransport card(
            { open(), apdu(kSelect, "9000"), apdu(kEmptyVerify, "63c5"), apdu(pinChange, "9000"), close(true) });
    CHECK(piv::changePin(card, piv::PinChange::Pin, view("123456"), view("24681357"), 5));
    checkReplayed(card);

    // The PUK: its tries as cardState reads them; then 00 24 00 81.
    const Bytes pukChange = changeCommand("24", "81", "12345678", "87654321");
    ReplayTransport puk({ open(), apdu(kSelect, "9000"), apdu(getMetadata(0x81), "050101 060103 9000"),
                          apdu(hex("00200081"), "63c3"), apdu(pukChange, "9000"), close(true) });
    CHECK(piv::changePin(puk, piv::PinChange::Puk, view("12345678"), view("87654321"), 3));
    checkReplayed(puk);

    // Unblock: RESET RETRY COUNTER, 00 2C 00 80, the PUK then the new PIN.
    const Bytes unblock = changeCommand("2c", "80", "12345678", "654321");
    ReplayTransport reset({ open(), apdu(kSelect, "9000"), apdu(getMetadata(0x81), "050101 06020303 9000"),
                            apdu(unblock, "9000"), close(true) });
    CHECK(piv::changePin(reset, piv::PinChange::Unblock, view("12345678"), view("654321"), 3));
    checkReplayed(reset);

    // Wrong: the tries left; blocked by it; another status; the counter moved since the prompt (no command at all).
    struct Case
    {
        const char *sw;
        Errc code;
        long detail;
    };
    for (const Case c : { Case{ "63c4", Errc::PinRefused, 4 }, Case{ "63c0", Errc::PinBlocked, 0 },
                          Case{ "6983", Errc::PinBlocked, 0 }, Case{ "6a80", Errc::CardStatus, 0x6A80 } }) {
        ReplayTransport wrong(
                { open(), apdu(kSelect, "9000"), apdu(kEmptyVerify, "63c5"), apdu(pinChange, c.sw), close(true) });
        auto r = piv::changePin(wrong, piv::PinChange::Pin, view("123456"), view("24681357"), 5);
        REQUIRE_FALSE(r);
        CHECK(r.error().code == c.code);
        CHECK(r.error().detail == c.detail);
        checkReplayed(wrong);
    }
    ReplayTransport moved({ open(), apdu(kSelect, "9000"), apdu(kEmptyVerify, "63c4"), close(true) });
    CHECK(piv::changePin(moved, piv::PinChange::Pin, view("123456"), view("24681357"), 5).error().code == Errc::Policy);
    checkReplayed(moved);
    ReplayTransport verified({ open(), apdu(kSelect, "9000"), apdu(kEmptyVerify, "9000"), close(true) });
    CHECK(piv::changePin(verified, piv::PinChange::Pin, view("123456"), view("24681357"), 5).error().code
          == Errc::Policy);
    checkReplayed(verified);

    // Before any APDU: lengths, a blocked or unknown count.
    ReplayTransport none({});
    CHECK(piv::changePin(none, piv::PinChange::Pin, view("12345"), view("24681357"), 5).error().code
          == Errc::Malformed);
    CHECK(piv::changePin(none, piv::PinChange::Pin, view("123456"), view("123456789"), 5).error().code
          == Errc::Malformed);
    CHECK(piv::changePin(none, piv::PinChange::Puk, view("12345678"), view("87654321"), 0).error().code
          == Errc::PinBlocked);
    CHECK(piv::changePin(none, piv::PinChange::Puk, view("12345678"), view("87654321"), -1).error().code
          == Errc::Policy);
    CHECK(none.opened() == 0);
}

namespace {

// A generation session against the factory 3DES key with a known witness and challenge: the commands and answers a
// card holding that key gives.
struct Generation
{
    const Bytes key = hex("010203040506070801020304050607080102030405060708");
    const Bytes witness = hex("1122334455667788");
    const Bytes challenge = hex("a1a2a3a4a5a6a7a8");
    Bytes sealed = Bytes(8), proof = Bytes(8);

    Generation()
    {
        REQUIRE(crypto::blockCipher(crypto::BlockCipher::TripleDes, true, key, witness, sealed));
        REQUIRE(crypto::blockCipher(crypto::BlockCipher::TripleDes, true, key, challenge, proof));
    }
    Bytes mutual() const
    {
        Bytes m = hex("008703 9b 16 7c14 8008");
        m.insert(m.end(), witness.begin(), witness.end());
        m.insert(m.end(), { 0x81, 0x08 });
        m.insert(m.end(), challenge.begin(), challenge.end());
        m.push_back(0x00);
        return m;
    }
    std::string sealedAnswer() const { return "7c0a8008" + toHex(sealed) + "9000"; }
    std::string proofAnswer() const { return "7c0a8208" + toHex(proof) + "9000"; }
    static std::string toHex(ByteView b)
    {
        std::string h;
        for (uint8_t v : b)
            h += std::format("{:02x}", v);
        return h;
    }
    // 7F49 63 { 86 61 <point> } 9000
    static std::string generated(ByteView point) { return "7f496386 61" + toHex(point) + "9000"; }
    std::vector<Event> session(std::string_view slotAnswer, std::string_view proofSw, std::string_view generatedSw)
    {
        std::vector<Event> e{ open(), apdu(kSelect, "9000"), apdu(getMetadata(0x84), slotAnswer) };
        if (!slotAnswer.starts_with("0202") && slotAnswer != "6a88") {
            e.push_back(close(true));
            return e;
        }
        e.push_back(apdu(hex("0087039b047c02800000"), sealedAnswer()));
        e.push_back(apdu(mutual(), proofSw));
        if (!proofSw.starts_with("7c0a8208" + toHex(proof))) {
            e.push_back(close(true));
            return e;
        }
        e.push_back(apdu(hex("00470084 05 ac03 800114 00"), generatedSw));
        e.push_back(close(true));
        return e;
    }
};

} // namespace

TEST_CASE("Generate: the slot empty, 9B's witness decrypted with our challenge, the card's proof checked, P-384")
{
    Generation g;
    ReplayTransport card(g.session("020201000301009000", g.proofAnswer(), Generation::generated(kG)));
    auto made = piv::generate(card, 0x84, piv::kAlg3Des, g.key, g.challenge);
    REQUIRE(made);
    CHECK(made->slot == 0x84);
    CHECK(made->alg == vault::kAlgP384);
    CHECK(std::ranges::equal(made->point, kG));
    checkReplayed(card);

    // An empty slot as a YubiKey says it (6A88) is empty too.
    ReplayTransport yubi(g.session("6a88", g.proofAnswer(), Generation::generated(kG)));
    CHECK(piv::generate(yubi, 0x84, piv::kAlg3Des, g.key, g.challenge));
    checkReplayed(yubi);

    // A key in the slot: refused before the management key is used.
    ReplayTransport held(g.session("0101149000", "", ""));
    auto r = piv::generate(held, 0x84, piv::kAlg3Des, g.key, g.challenge);
    REQUIRE_FALSE(r);
    CHECK(r.error().code == Errc::Policy);
    CHECK(r.error().detail == 0x14);
    checkReplayed(held);

    // The card refuses our witness (a wrong key), or answers a proof that is not our challenge encrypted.
    for (const char *sw : { "6a80", "6982" }) {
        ReplayTransport wrong(g.session("020201000301009000", sw, ""));
        CHECK(piv::generate(wrong, 0x84, piv::kAlg3Des, g.key, g.challenge).error().code == Errc::AuthFailed);
        checkReplayed(wrong);
    }
    ReplayTransport impostor(g.session("020201000301009000", "7c0a8208000000000000000090 00", ""));
    CHECK(piv::generate(impostor, 0x84, piv::kAlg3Des, g.key, g.challenge).error().code == Errc::AuthFailed);
    checkReplayed(impostor);

    // GENERATE answers: refused, no point, a point off the curve, a P-256 point.
    Bytes offCurve = kG;
    offCurve[96] ^= 1;
    for (const std::string &answer : { std::string("6a80"), std::string("9000"), Generation::generated(offCurve),
                                       std::string("7f494386 41 04") + std::string(128, '1') + "9000" }) {
        INFO(answer);
        ReplayTransport bad(g.session("020201000301009000", g.proofAnswer(), answer));
        CHECK_FALSE(piv::generate(bad, 0x84, piv::kAlg3Des, g.key, g.challenge));
        checkReplayed(bad);
    }

    // Before any APDU: not a retired slot, a key of the wrong size, an unknown algorithm, a challenge of the wrong size.
    ReplayTransport none({});
    for (const int slot : { 0x9A, 0x9B, 0x9C, 0x9D, 0x9E, 0x81, 0x96 })
        CHECK(piv::generate(none, static_cast<uint8_t>(slot), piv::kAlg3Des, g.key).error().code == Errc::Policy);
    CHECK(piv::generate(none, 0x84, piv::kAlg3Des, ByteView(g.key).first(16)).error().code == Errc::Malformed);
    CHECK(piv::generate(none, 0x84, piv::kAlgAes256, g.key).error().code == Errc::Malformed);
    CHECK(piv::generate(none, 0x84, 0x07, g.key).error().code == Errc::Unsupported);
    CHECK(piv::generate(none, 0x84, piv::kAlg3Des, g.key, Bytes(16)).error().code == Errc::Malformed);
    CHECK(none.opened() == 0);
    CHECK(piv::managementKeySize(piv::kAlgAes128) == 16);
    CHECK(piv::managementKeySize(piv::kAlgAes192) == 24);
    CHECK(piv::managementKeySize(piv::kAlgAes256) == 32);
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
