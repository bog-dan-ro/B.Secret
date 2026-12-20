// SPDX-License-Identifier: GPL-3.0-or-later
// The lock on card removal: a vault opened with the card locks when that card leaves its reader, is taken
// out and put back, or cannot be checked; a vault opened otherwise is not watched. The fake card plays the
// reader (FakeCard::presence); the serve loop's checks are called directly.
#include "CoreRig.hpp"
#include "FakeCard.hpp"
#include "custody/piv/Piv.hpp"

#include <doctest/doctest.h>

using namespace bsecret;
using namespace bsecret::test;

namespace {

// A vault whose only recipient is the fake card's key-management slot.
void cardVault(Rig &rig, FakeCard &card)
{
    vault::Vault v = vault::newVault();
    piv::SlotKey key{ 0x82, vault::kAlgP384, card.kmPoint };
    auto recipient = piv::wrap(key, view("card"), v.id, test::key(rig.vault.master));
    REQUIRE(recipient);
    v.recipients.push_back(std::move(*recipient));
    auto bytes = vault::writeVault(v, test::key(rig.vault.master));
    REQUIRE(bytes);
    REQUIRE(vault::writeVaultFile(rig.vault.dir, *bytes));
}

void unlockWithCard(Rig &rig)
{
    rig.bqs->answer({ pin("123456") });
    REQUIRE_FALSE(rig.call(UnlockRequest{}).status);
    REQUIRE_FALSE(rig.core->locked());
    rig.bqs->seen(2);
    rig.bqs->clear();
}

bool lockNoted(Rig &rig)
{
    for (const Seen &s : rig.bqs->seen(1)) {
        if (s.type == kStateNote && s.locked)
            return true;
    }
    return false;
}

} // namespace

TEST_CASE("Opened with the card: watched; taking it out locks; the next unlock watches again")
{
    FakeCard card;
    Rig rig(false, &card);
    cardVault(rig, card);
    CHECK_FALSE(rig.core->watchingCard());
    unlockWithCard(rig);
    CHECK(rig.core->watchingCard());
    rig.core->checkCard();
    CHECK_FALSE(rig.core->locked()); // still in, as it was

    card.present = false;
    rig.core->checkCard();
    CHECK(rig.core->locked());
    CHECK_FALSE(rig.core->watchingCard());
    CHECK(lockNoted(rig)); // B.QS learns it
    CHECK(card.unwatches == 1);
    const int checks = card.presenceChecks;
    rig.core->checkCard(); // not watching: nothing asked
    CHECK(card.presenceChecks == checks);

    // Back in (pcsc-lite counts the removal and the insertion): the next request asks for the PIN again.
    card.present = true;
    card.events = 2;
    rig.bqs->clear();
    unlockWithCard(rig);
    CHECK(rig.core->watchingCard());
    rig.core->checkCard();
    CHECK_FALSE(rig.core->locked()); // the count at this unlock is the new reference
}

TEST_CASE("Taken out and put back between two checks: the count changed, locked")
{
    FakeCard card;
    Rig rig(false, &card);
    cardVault(rig, card);
    unlockWithCard(rig);
    ++card.events;
    rig.core->checkCard();
    CHECK(rig.core->locked());
    CHECK(lockNoted(rig));
}

TEST_CASE("A check that fails locks, at the unlock too; a reader that cannot tell is not watched")
{
    SUBCASE("fails later")
    {
        FakeCard card;
        Rig rig(false, &card);
        cardVault(rig, card);
        unlockWithCard(rig);
        card.presenceFails = true;
        rig.core->checkCard();
        CHECK(rig.core->locked());
    }
    SUBCASE("fails at the unlock: the first check locks")
    {
        FakeCard card;
        Rig rig(false, &card);
        cardVault(rig, card);
        card.presenceFails = true;
        unlockWithCard(rig);
        CHECK(rig.core->watchingCard());
        card.presenceFails = false; // even if it works again
        rig.core->checkCard();
        CHECK(rig.core->locked());
    }
    SUBCASE("cannot tell")
    {
        FakeCard card;
        card.canTell = false;
        Rig rig(false, &card);
        cardVault(rig, card);
        unlockWithCard(rig);
        CHECK_FALSE(rig.core->watchingCard());
        card.present = false;
        rig.core->checkCard();
        CHECK_FALSE(rig.core->locked());
    }
}

TEST_CASE("Opened otherwise (recovery key), or locked by request: the card is not watched")
{
    FakeCard card;
    Rig rig(true, &card); // recovery key and passphrase, no card recipient
    rig.unlock();
    CHECK_FALSE(rig.core->locked());
    CHECK_FALSE(rig.core->watchingCard());
    card.present = false;
    rig.core->checkCard();
    CHECK_FALSE(rig.core->locked());
    CHECK(card.presenceChecks == 0);

    FakeCard other;
    Rig byCard(false, &other);
    cardVault(byCard, other);
    unlockWithCard(byCard);
    CHECK_FALSE(byCard.call(LockRequest{}).status);
    CHECK_FALSE(byCard.core->watchingCard());
    CHECK(other.unwatches == 1);
}
