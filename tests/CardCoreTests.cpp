// SPDX-License-Identifier: GPL-3.0-or-later
// The smart card from the manager in the core (handoff 10, stage 3, docs/manager.md): CardInfo read without a PIN,
// CardPin (change the PIN or the PUK, unblock the PIN) and CardGenerate (a P-384 key in an empty retired slot no
// custody uses), behind the manager's gate only, every value typed in B.QS's CardSecret prompt; against FakeCard,
// whose wrong-PIN, wrong-PUK and wrong-key paths are the only ones these tests take.
#include "CoreRig.hpp"
#include "FakeCard.hpp"

#include "custody/piv/Piv.hpp"

#include <doctest/doctest.h>

#include <cstdlib>

using namespace bsecret;
using namespace bsecret::test;

namespace {

constexpr uint64_t kInode = 0x4d4a;
const Who kManager{
    "exe:/usr/bin/bsecret-manager", "/usr/bin/bsecret-manager", geteuid(), {}, {}, kInode, identity::Clean::Yes
};
constexpr std::string_view kFactoryKey = "010203040506070801020304050607080102030405060708";

// The prompts B.QS drew, without the State notes and Launch questions.
std::vector<Seen> drawn(const std::vector<Seen> &seen)
{
    std::vector<Seen> out;
    for (const Seen &s : seen) {
        if (s.type != kStateNote && s.type != kLaunchQuery)
            out.push_back(s);
    }
    return out;
}

// A rig whose B.QS has the manager's launch record.
struct CardRig
{
    FakeCard card;
    Rig rig;
    explicit CardRig(bool vault = false) : rig(vault, &card) { rig.bqs->launched(kInode, std::string(kManagerExe)); }

    DecodedReply call(const Request &r, const Who &who = kManager) { return rig.call(r, who); }
    Errc error(const Request &r, const Who &who = kManager)
    {
        const auto reply = call(r, who);
        REQUIRE(reply.status);
        return reply.status->code;
    }
    CardInfoReply info()
    {
        const auto r = call(CardInfoRequest{});
        REQUIRE_FALSE(r.status);
        return std::get<CardInfoReply>(r.body);
    }
    // A vault opened by the card's slot 82 (and the recovery key): what a custody uses.
    void cardVault()
    {
        vault::Vault v = vault::newVault();
        piv::SlotKey key{ 0x82, vault::kAlgP384, card.kmPoint };
        auto onCard = piv::wrap(key, view("work"), v.id, test::key(rig.vault.master));
        auto recovery = custody::recoveryRecipient(rig.vault.recoveryKey.span(), v.id, test::key(rig.vault.master));
        REQUIRE(onCard);
        REQUIRE(recovery);
        v.recipients.push_back(std::move(*onCard));
        v.recipients.push_back(std::move(*recovery));
        auto bytes = vault::writeVault(v, test::key(rig.vault.master));
        REQUIRE(bytes);
        REQUIRE(vault::writeVaultFile(rig.vault.dir, *bytes));
    }
};

const CardSlot *slotIn(const CardInfoReply &info, uint8_t slot)
{
    const auto it = std::ranges::find_if(info.cardSlots, [slot](const CardSlot &c) { return c.slot == slot; });
    return it == info.cardSlots.end() ? nullptr : &*it;
}

} // namespace

TEST_CASE("CardInfo: behind the gate only; the tries, the management key, every slot and who uses it; no PIN spent")
{
    CardRig r;
    r.card.others = { { 0x83, 0x11 }, { 0x84, 0x14 } };
    CHECK(r.error(CardInfoRequest{}, kA) == Errc::Policy); // a program
    CHECK(r.card.opens == 0);

    setenv("BSECRET_SSH_AGENT", "1", 1);
    const CardInfoReply info = r.info(); // no vault yet
    unsetenv("BSECRET_SSH_AGENT");
    CHECK(info.reader);
    CHECK(info.present);
    CHECK(info.pinTries == 5);
    CHECK(info.pukTries == 3); // PivApplet: its empty VERIFY of the PUK, as its tag 06 is the total
    CHECK(info.keyAlg == 0x03);
    CHECK(info.keyDefault == KeyDefault::Unknown); // PivApplet 0.9.0's 9B metadata has no default flag
    std::vector<uint8_t> listed;
    for (const CardSlot &c : info.cardSlots)
        listed.push_back(c.slot);
    CHECK(listed
          == std::vector<uint8_t>{ 0x9A, 0x9C, 0x9D, 0x9E, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B,
                                   0x8C }); // 8D..95: 6A86, not on this card
    CHECK(slotIn(info, 0x9A)->alg == 0x14);
    CHECK(slotIn(info, 0x9A)->usedBy == kUsedBySsh);
    CHECK(slotIn(info, 0x9C)->alg == 0);
    CHECK(slotIn(info, 0x82)->alg == 0x14);
    CHECK(slotIn(info, 0x82)->usedBy == 0);
    CHECK(slotIn(info, 0x83)->alg == 0x11);
    CHECK(slotIn(info, 0x85)->alg == 0);
    CHECK(r.card.verifies == 0);
    CHECK(r.card.resets == 0);
    CHECK(r.card.tries == FakeCard::kMaxTries);
    CHECK(r.card.pukTries == FakeCard::kMaxPukTries);
    CHECK(drawn(r.rig.bqs->seen()).empty()); // no unlock, no grant

    // The vault's card custody, from the file while locked; the SSH agent off: 9A used by nothing.
    r.cardVault();
    REQUIRE(r.rig.core->locked());
    const CardInfoReply withVault = r.info();
    CHECK(slotIn(withVault, 0x82)->usedBy == kUsedByVault);
    CHECK(slotIn(withVault, 0x9A)->usedBy == 0);

    // A YubiKey says the PUK's tries in its metadata (total, left), and a default flag for its management key.
    r.card.yubiKey = true;
    r.card.pukTries = 2;
    r.card.keyDefault = true;
    const CardInfoReply yubi = r.info();
    CHECK(yubi.pukTries == 2);
    CHECK(yubi.keyDefault == KeyDefault::Yes);
    r.card.keyDefault = false;
    CHECK(r.info().keyDefault == KeyDefault::No);

    // A PIN left verified by another client: unknown, not a count.
    r.card.verified = true;
    CHECK(r.info().pinTries == -1);
    r.card.verified = false;

    r.card.present = false;
    const CardInfoReply absent = r.info();
    CHECK(absent.reader);
    CHECK_FALSE(absent.present);
    CHECK(absent.cardSlots.empty());
    r.card.reader = false;
    CHECK_FALSE(r.info().reader);
}

TEST_CASE("CardPin: the current PIN, then the new one, each in a CardSecret prompt; one CHANGE REFERENCE DATA, reset")
{
    CardRig r;
    CHECK(r.error(CardPinRequest{ CardAction::ChangePin }, kA) == Errc::Policy); // a program: nothing asked
    CHECK(r.card.opens == 0);
    CHECK(drawn(r.rig.bqs->seen()).empty());

    Audit audit;
    r.rig.bqs->answer({ pin("123456"), pin("24681357") });
    REQUIRE_FALSE(r.call(CardPinRequest{ CardAction::ChangePin }).status);
    const auto seen = drawn(r.rig.bqs->seen(2));
    REQUIRE(seen.size() == 2);
    CHECK(seen[0].type == kCardSecretPrompt);
    CHECK(seen[0].exe == "/usr/bin/bsecret-manager");
    CHECK(seen[0].action == CardAction::ChangePin);
    CHECK(seen[0].what == CardSecret::Pin);
    CHECK(seen[0].tries == 5);
    CHECK(seen[1].what == CardSecret::NewPin);
    CHECK(seen[1].tries == -1);
    CHECK(r.card.pin == "24681357");
    CHECK(r.card.changes == 1);
    CHECK(r.card.resets >= 1);
    CHECK_FALSE(r.card.verified);
    const std::string lines = audit.lines();
    CHECK(lines.find("card-pin exe=/usr/bin/bsecret-manager action=change-pin result=ok") != std::string::npos);
    CHECK(lines.find("24681357") == std::string::npos);
    CHECK(lines.find("123456") == std::string::npos);

    // A wrong current PIN: the reply says so with the tries left; nothing changed, asked once.
    r.rig.bqs->clear();
    r.rig.bqs->answer({ pin("000000"), pin("11223344") });
    const auto wrong = r.call(CardPinRequest{ CardAction::ChangePin });
    REQUIRE(wrong.status);
    CHECK(wrong.status->code == Errc::PinRefused);
    CHECK(wrong.status->detail == 4);
    CHECK(r.card.pin == "24681357");
    CHECK(r.card.tries == 4);
    CHECK(audit.lines().find("action=change-pin result=pin-refused detail=4") != std::string::npos);

    // A cancel at either prompt: nothing reaches the card.
    const int changes = r.card.changes;
    r.rig.bqs->answer({ cancel() });
    CHECK(r.error(CardPinRequest{ CardAction::ChangePin }) == Errc::Policy);
    r.rig.bqs->answer({ pin("24681357"), cancel() });
    CHECK(r.error(CardPinRequest{ CardAction::ChangePin }) == Errc::Policy);
    CHECK(r.card.changes == changes);
    CHECK(r.card.tries == 4); // the prompts showed 4 and nothing was spent

    // Back to the factory PIN, with the tries shown as they are.
    r.rig.bqs->clear();
    r.rig.bqs->answer({ pin("24681357"), pin("123456") });
    REQUIRE_FALSE(r.call(CardPinRequest{ CardAction::ChangePin }).status);
    CHECK(drawn(r.rig.bqs->seen(2))[0].tries == 4);
    CHECK(r.card.pin == "123456");
    CHECK(r.card.tries == FakeCard::kMaxTries);
}

TEST_CASE("CardPin: the PUK changed; the PIN unblocked with it; a blocked PIN or PUK refused before any prompt")
{
    CardRig r;
    Audit audit;
    r.rig.bqs->answer({ pin("12345678"), pin("87654321") });
    REQUIRE_FALSE(r.call(CardPinRequest{ CardAction::ChangePuk }).status);
    auto seen = drawn(r.rig.bqs->seen(2));
    REQUIRE(seen.size() == 2);
    CHECK(seen[0].what == CardSecret::Puk);
    CHECK(seen[0].tries == 3);
    CHECK(seen[0].action == CardAction::ChangePuk);
    CHECK(seen[1].what == CardSecret::NewPuk);
    CHECK(r.card.puk == "87654321");
    CHECK(audit.lines().find("action=change-puk result=ok") != std::string::npos);

    // A blocked PIN: changing it is refused at once; unblocked with the PUK, a new PIN and the counter full.
    r.card.tries = 0;
    r.rig.bqs->clear();
    CHECK(r.error(CardPinRequest{ CardAction::ChangePin }) == Errc::PinBlocked);
    CHECK(drawn(r.rig.bqs->seen()).empty());
    r.rig.bqs->answer({ pin("87654321"), pin("13572468") });
    REQUIRE_FALSE(r.call(CardPinRequest{ CardAction::UnblockPin }).status);
    seen = drawn(r.rig.bqs->seen(2));
    REQUIRE(seen.size() == 2);
    CHECK(seen[0].what == CardSecret::Puk);
    CHECK(seen[0].action == CardAction::UnblockPin);
    CHECK(seen[1].what == CardSecret::NewPin);
    CHECK(r.card.pin == "13572468");
    CHECK(r.card.tries == FakeCard::kMaxTries);
    CHECK(audit.lines().find("action=unblock-pin result=ok") != std::string::npos);

    // A wrong PUK (the fake card only): refused with the tries left, the PIN unchanged.
    r.rig.bqs->clear();
    r.rig.bqs->answer({ pin("00000000"), pin("11111111") });
    const auto wrong = r.call(CardPinRequest{ CardAction::UnblockPin });
    REQUIRE(wrong.status);
    CHECK(wrong.status->code == Errc::PinRefused);
    CHECK(wrong.status->detail == 2);
    CHECK(r.card.pin == "13572468");
    r.card.pukTries = 0;
    r.rig.bqs->clear();
    CHECK(r.error(CardPinRequest{ CardAction::ChangePuk }) == Errc::PinBlocked);
    CHECK(r.error(CardPinRequest{ CardAction::UnblockPin }) == Errc::PinBlocked);
    CHECK(drawn(r.rig.bqs->seen()).empty());
}

TEST_CASE("CardPin: a PIN another client left verified is reset first, so the card checks the current one")
{
    CardRig r;
    r.card.verified = true;
    const int resets = r.card.resets;
    r.rig.bqs->answer({ pin("999999"), pin("24681357") });
    const auto wrong = r.call(CardPinRequest{ CardAction::ChangePin });
    REQUIRE(wrong.status);
    CHECK(wrong.status->code == Errc::PinRefused); // not accepted on the strength of the other client's VERIFY
    CHECK(r.card.resets >= resets + 2); // the reset before, and the one after
    CHECK(drawn(r.rig.bqs->seen(1))[0].tries == 5);
    CHECK(r.card.pin == "123456");
    // No card: Unsupported, nothing asked.
    Rig none(false);
    none.bqs->launched(kInode, std::string(kManagerExe));
    CHECK(none.callError(CardPinRequest{ CardAction::ChangePin }, kManager) == Errc::Unsupported);
    CHECK(drawn(none.bqs->seen()).empty());
}

TEST_CASE("CardGenerate: retired, empty, unused slots only; the management key typed; the new key opens the vault")
{
    CardRig r;
    r.cardVault(); // slot 82 is the vault's
    Audit audit;
    // Refused before any prompt and any card session: 9A (and every non-retired slot), the vault's slot.
    for (const int slot : { 0x9A, 0x9C, 0x9D, 0x9E, 0x9B, 0x81, 0x96 })
        CHECK(r.error(CardGenerateRequest{ static_cast<uint8_t>(slot) }) == Errc::Policy);
    CHECK(r.error(CardGenerateRequest{ 0x82 }) == Errc::Policy);
    CHECK(r.card.opens == 0);
    CHECK(drawn(r.rig.bqs->seen()).empty());
    CHECK(audit.lines().find("card-generate exe=/usr/bin/bsecret-manager slot=9a reason=not-retired result=policy")
          != std::string::npos);
    CHECK(audit.lines().find("slot=82 reason=custody result=policy") != std::string::npos);
    // A slot holding a key no custody uses: refused after reading the card, before the prompt.
    r.card.others = { { 0x83, 0x11 } };
    CHECK(r.error(CardGenerateRequest{ 0x83 }) == Errc::Policy);
    CHECK(audit.lines().find("slot=83 reason=holds-key result=policy") != std::string::npos);
    CHECK(drawn(r.rig.bqs->seen()).empty());
    // A slot this card does not have.
    const auto absent = r.call(CardGenerateRequest{ 0x8D });
    REQUIRE(absent.status);
    CHECK(absent.status->code == Errc::CardStatus);
    CHECK(absent.status->detail == 0x6A86);
    CHECK(r.card.keyAuths == 0);

    // Cancelled, a wrong key (the fake card only), a key that is not 48 hex digits: no key made.
    r.rig.bqs->answer({ cancel() });
    CHECK(r.error(CardGenerateRequest{ 0x84 }) == Errc::Policy);
    r.rig.bqs->answer({ pin("0102030405060708010203040506070801020304050607FF") });
    CHECK(r.error(CardGenerateRequest{ 0x84 }) == Errc::AuthFailed);
    r.rig.bqs->answer({ pin("01020304") });
    CHECK(r.error(CardGenerateRequest{ 0x84 }) == Errc::Malformed);
    r.rig.bqs->answer({ pin("0102030405060708010203040506070801020304050607xx") });
    CHECK(r.error(CardGenerateRequest{ 0x84 }) == Errc::Malformed);
    CHECK(r.card.generations == 0);
    CHECK_FALSE(r.card.pointOf(0x84));

    // The factory key: a P-384 key in 84, its point the reply; the card reset; CardInfo shows it.
    r.rig.bqs->clear();
    r.rig.bqs->answer({ pin(kFactoryKey) });
    const auto made = r.call(CardGenerateRequest{ 0x84 });
    REQUIRE_FALSE(made.status);
    const auto seen = drawn(r.rig.bqs->seen(1));
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].type == kCardSecretPrompt);
    CHECK(seen[0].action == CardAction::Generate);
    CHECK(seen[0].what == CardSecret::ManagementKey);
    CHECK(seen[0].slot == 0x84);
    CHECK(seen[0].alg == 0x03);
    REQUIRE(r.card.pointOf(0x84));
    CHECK(std::get<CardGenerateReply>(made.body).point == *r.card.pointOf(0x84));
    CHECK(r.card.generations == 1);
    CHECK(r.card.verifies == 0); // no PIN
    CHECK(slotIn(r.info(), 0x84)->alg == 0x14);
    CHECK(audit.lines().find("slot=84 reason=- result=ok") != std::string::npos);
    CHECK(audit.lines().find(std::string(kFactoryKey)) == std::string::npos);
    // Not twice: 84 holds a key now.
    CHECK(r.error(CardGenerateRequest{ 0x84 }) == Errc::Policy);

    // Added as a custody (no new master), first; lock; the card's PIN opens the vault through slot 84.
    r.rig.bqs->clear();
    r.rig.bqs->answer({ cancel(), pin(r.rig.vault.recoveryText), consent(Consent::AllowOnce),
                        consent(Consent::AllowOnce) }); // unlock (card cancelled, recovery), ManagerAccess, Confirm
    const auto set = r.call(CustodySetRequest{
            { { kCustodyPiv, 0, 0x84, "new" }, { kCustodyKeep, 0, 0, {} }, { kCustodyKeep, 1, 0, {} } } });
    REQUIRE_FALSE(set.status);
    REQUIRE_FALSE(r.rig.call(LockRequest{}).status);
    r.rig.bqs->clear();
    r.rig.bqs->answer({ pin("123456") });
    REQUIRE_FALSE(r.rig.call(UnlockRequest{}).status);
    const auto unlock = drawn(r.rig.bqs->seen(1));
    REQUIRE(unlock.size() == 1);
    CHECK(unlock[0].label == "new");
    CHECK_FALSE(r.rig.core->locked());
    CHECK(slotIn(r.info(), 0x84)->usedBy == kUsedByVault);
}

TEST_CASE("CardGenerate with an AES-256 management key: 64 hex digits, 16-byte blocks")
{
    CardRig r;
    r.card.keyAlg = 0x0C;
    r.card.managementKey = Bytes(32, 0x5c);
    r.rig.bqs->answer({ pin(std::string(64, 'c')) }); // the wrong key: 0xCC...
    CHECK(r.error(CardGenerateRequest{ 0x85 }) == Errc::AuthFailed);
    std::string key;
    for (int i = 0; i < 32; ++i)
        key += "5C";
    r.rig.bqs->clear();
    r.rig.bqs->answer({ pin(key) });
    REQUIRE_FALSE(r.call(CardGenerateRequest{ 0x85 }).status);
    CHECK(drawn(r.rig.bqs->seen(1))[0].alg == 0x0C);
    CHECK(r.card.pointOf(0x85));
}
