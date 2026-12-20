// SPDX-License-Identifier: GPL-3.0-or-later
// The vault's custodies in the core (handoff 10, stage 2, docs/manager.md): CustodySet behind the manager's gate and
// grant, always confirmed in B.QS; additions and a new order with the master kept; anything removed or changed makes a
// new master (decision 5) — an old copy of the file and the removed secret open that copy, never the new file; a kept
// recovery key retyped or new; a cancel at any step writes nothing. And CardInfo, read without a PIN.
#include "CoreRig.hpp"
#include "FakeCard.hpp"

#include "custody/piv/Piv.hpp"
#ifdef BSECRET_HAVE_TPM
#  include "custody/tpm/Tpm.hpp"
#endif

#include <doctest/doctest.h>

#include <cstdlib>

using namespace bsecret;
using namespace bsecret::test;

namespace {

constexpr uint64_t kInode = 0x4d48;
const Who kManager{
    "exe:/usr/bin/bsecret-manager", "/usr/bin/bsecret-manager", geteuid(), {}, {}, kInode, identity::Clean::Yes
};

std::vector<uint16_t> prompts(const std::vector<Seen> &seen)
{
    std::vector<uint16_t> t;
    for (const Seen &s : seen) {
        if (s.type != kStateNote && s.type != kLaunchQuery)
            t.push_back(s.type);
    }
    return t;
}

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

// Unlocked with the recovery key, B.QS's record for the manager, the manager let in.
void letIn(Rig &rig)
{
    rig.unlock();
    rig.bqs->launched(kInode, std::string(kManagerExe));
    rig.bqs->answer({ consent(Consent::AllowOnce) });
    REQUIRE_FALSE(rig.call(ManagerListRequest{}, kManager).status);
    rig.bqs->clear();
}

CustodyItem keep(uint8_t index)
{
    return { kCustodyKeep, index, 0, {} };
}

CustodyItem added(uint16_t type, uint8_t slot = 0, std::string_view label = {})
{
    return { type, 0, slot, label };
}

Errc set(Rig &rig, std::vector<CustodyItem> items)
{
    const auto r = rig.call(CustodySetRequest{ std::move(items) }, kManager);
    return r.status ? r.status->code : Errc{};
}

Bytes file(const Rig &rig)
{
    auto f = vault::readVaultFile(rig.vault.dir);
    REQUIRE(f);
    return std::move(*f);
}

vault::Outer outer(const Bytes &f)
{
    auto o = vault::readOuter(f);
    REQUIRE(o);
    return std::move(*o);
}

std::vector<uint16_t> types(const Bytes &f)
{
    std::vector<uint16_t> t;
    for (const vault::Recipient &r : outer(f).recipients)
        t.push_back(r.type);
    return t;
}

const vault::Recipient &recipient(const vault::Outer &o, uint16_t type)
{
    const auto it = std::ranges::find_if(o.recipients, [&](const vault::Recipient &r) { return r.type == type; });
    REQUIRE(it != o.recipients.end());
    return *it;
}

// The master the file's recovery recipient opens with this key; empty if it does not.
SecureBuffer byRecovery(const Bytes &f, std::string_view text)
{
    const vault::Outer o = outer(f);
    auto k = custody::parseRecoveryKey(view(text));
    REQUIRE(k);
    auto m = custody::recoveryUnwrap(k->span(), recipient(o, vault::kTypeRecovery), o.header.id);
    return m ? std::move(*m) : SecureBuffer{};
}

std::string valueOf(const Bytes &f, const SecureBuffer &master, std::string_view owner, const SecretId &id)
{
    auto v = vault::openVault(f, key(master));
    REQUIRE(v);
    auto value = vault::getSecret(*v, key(master), view(owner), id);
    REQUIRE(value);
    return std::string(text(value->span()));
}

} // namespace

TEST_CASE("CustodySet is the manager's: anyone else is refused before any prompt; the manager after the grant")
{
    Rig rig; // locked
    CHECK(rig.callError(CustodySetRequest{ { keep(1) } }) == Errc::Policy); // a program
    CHECK(rig.callError(CustodySetRequest{ { keep(1) } }, kManager) == Errc::Policy); // no launch record
    CHECK(prompts(rig.bqs->seen()).empty());
    const Bytes before = file(rig);

    rig.bqs->launched(kInode, std::string(kManagerExe));
    rig.bqs->answer({ pin(rig.vault.recoveryText), consent(Consent::Deny) }); // unlock, then ManagerAccess: no
    CHECK(set(rig, { keep(1) }) == Errc::Policy);
    CHECK(prompts(rig.bqs->seen(3)) == std::vector<uint16_t>{ kUnlockPrompt, kManagerAccessPrompt });
    CHECK(file(rig) == before);
}

TEST_CASE("A new order or an addition: confirmed, the master stays, the new card read without a PIN")
{
    FakeCard card;
    Rig rig(true, &card); // recovery, passphrase
    letIn(rig);
    const SecretId id = rig.store("ssh", "hunter2");
    Audit audit;

    // The same list: nothing to ask, nothing written.
    const Bytes before = file(rig);
    CHECK(set(rig, { keep(0), keep(1) }) == Errc{});
    CHECK(prompts(rig.bqs->seen()).empty());
    CHECK(file(rig) == before);

    // The card in slot 82 added first: one prompt, listing the change.
    rig.bqs->answer({ consent(Consent::AllowOnce) });
    CHECK(set(rig, { added(kCustodyPiv, 0x82, "work"), keep(0), keep(1) }) == Errc{});
    const auto seen = drawn(rig.bqs->seen(2));
    REQUIRE(prompts(seen) == std::vector<uint16_t>{ kConfirmCustodyPrompt });
    CHECK(seen[0].exe == kManagerExe);
    CHECK_FALSE(seen[0].rotate);
    using L = std::tuple<CustodyChange, uint16_t, std::string>;
    CHECK(seen[0].lines
          == std::vector<L>{ { CustodyChange::Added, 2, "work" },
                             { CustodyChange::Kept, 5, "" },
                             { CustodyChange::Kept, 4, "" } });
    CHECK(card.verifies == 0);
    const Bytes now = file(rig);
    CHECK(types(now) == std::vector<uint16_t>{ 2, 5, 4 });
    CHECK(valueOf(now, rig.vault.master, "exe:/usr/bin/a", id) == "hunter2"); // the same master
    CHECK(audit.lines().find("custody exe=/usr/bin/bsecret-manager custodies=card,recovery,passphrase removed=- "
                             "rotated=no recovery=- result=ok")
          != std::string::npos);

    // A new order only.
    rig.bqs->clear();
    rig.bqs->answer({ consent(Consent::AllowOnce) });
    CHECK(set(rig, { keep(1), keep(0), keep(2) }) == Errc{});
    CHECK(prompts(rig.bqs->seen(1)) == std::vector<uint16_t>{ kConfirmCustodyPrompt });
    CHECK(types(file(rig)) == std::vector<uint16_t>{ 5, 2, 4 });

    // The card it added opens the vault.
    rig.call(LockRequest{});
    rig.bqs->clear();
    rig.bqs->answer({ cancel(), pin("123456") }); // the recovery key is first now: skipped
    REQUIRE_FALSE(rig.call(UnlockRequest{}).status);
    CHECK(prompts(rig.bqs->seen(3)) == std::vector<uint16_t>{ kUnlockPrompt, kUnlockPrompt });
    CHECK(rig.core->watchingCard());
}

TEST_CASE("Removing a custody makes a new master: the old file and the removed passphrase open the old file only")
{
    Rig rig; // card-shaped 82 (the P-384 generator), recovery, passphrase
    letIn(rig);
    const SecretId id = rig.store("ssh", "hunter2");
    const Bytes old = file(rig);
    Audit audit;

    rig.bqs->answer({ consent(Consent::AllowOnce), pin(rig.vault.recoveryText) }); // confirm; retype the key
    CHECK(set(rig, { keep(0), keep(1) }) == Errc{});
    const auto seen = drawn(rig.bqs->seen(3));
    REQUIRE(prompts(seen) == std::vector<uint16_t>{ kConfirmCustodyPrompt, kRecoveryChoicePrompt });
    CHECK(seen[0].rotate);
    using L = std::tuple<CustodyChange, uint16_t, std::string>;
    CHECK(seen[0].lines
          == std::vector<L>{ { CustodyChange::Kept, 2, "card" },
                             { CustodyChange::Kept, 5, "" },
                             { CustodyChange::Removed, 4, "" } });
    CHECK_FALSE(seen[1].again);
    CHECK(audit.lines().find("custody exe=/usr/bin/bsecret-manager custodies=card,recovery removed=passphrase "
                             "rotated=yes recovery=retyped result=ok")
          != std::string::npos);

    const Bytes now = file(rig);
    CHECK(types(now) == std::vector<uint16_t>{ 2, 5 });
    CHECK(outer(now).header.id == outer(old).header.id); // the same vault

    // The old copy and the removed passphrase: the old master, which opens the old copy.
    const vault::Outer o = outer(old);
    auto oldMaster = custody::passphraseUnwrap(view(kPassphrase), recipient(o, vault::kTypePassphrase), o.header.id);
    REQUIRE(oldMaster);
    CHECK(crypto::equal(oldMaster->span(), rig.vault.master.span()));
    CHECK(valueOf(old, *oldMaster, "exe:/usr/bin/a", id) == "hunter2");
    // ... and never the new file, whose recipients hold no passphrase.
    CHECK(vault::openVault(now, key(*oldMaster)).error().code == Errc::AuthFailed);
    for (const uint16_t type : types(now))
        CHECK(type != vault::kTypePassphrase);

    // The retyped recovery key opens the new file to a new master; the entries are all there.
    const SecureBuffer newMaster = byRecovery(now, rig.vault.recoveryText);
    REQUIRE(newMaster.size() == vault::kMasterSize);
    CHECK_FALSE(crypto::equal(newMaster.span(), oldMaster->span()));
    CHECK(valueOf(now, newMaster, "exe:/usr/bin/a", id) == "hunter2");

    // The kept card recipient wraps the new master to the same public point, under a new ephemeral key. Its private
    // key is 1 (the point is the generator), so the ECDH secret is the ephemeral point's x.
    const vault::Outer n = outer(now);
    const auto card = vault::parsePiv(recipient(n, vault::kTypePivP384));
    const auto oldCard = vault::parsePiv(recipient(o, vault::kTypePivP384));
    REQUIRE(card);
    REQUIRE(oldCard);
    CHECK(std::ranges::equal(card->cardPoint, oldCard->cardPoint));
    CHECK_FALSE(std::ranges::equal(card->ephemeralPoint, oldCard->ephemeralPoint));
    CHECK(text(card->label) == "card");
    SecureBuffer kek = secure(crypto::kKeySize, 0);
    Writer info;
    info.bytes(view("B.Secret v1 piv"));
    info.bytes(n.header.id);
    info.u8(card->slot);
    crypto::hkdf(kek.span(), card->ephemeralPoint.subspan(1, 48), card->ephemeralPoint, info.data());
    auto viaCard = vault::unwrapMaster(recipient(n, vault::kTypePivP384), n.header.id, key(kek));
    REQUIRE(viaCard);
    CHECK(crypto::equal(viaCard->span(), newMaster.span()));

    // The core holds the new master: it stays unlocked and writes under it; locked, the recovery key opens it.
    const SecretId later = rig.store("git", "token");
    CHECK(valueOf(file(rig), newMaster, "exe:/usr/bin/a", later) == "token");
    rig.call(LockRequest{});
    rig.bqs->clear();
    rig.bqs->answer({ pin(rig.vault.recoveryText) });
    REQUIRE_FALSE(rig.call(UnlockRequest{}).status);
    rig.bqs->answer({ consent(Consent::AllowOnce) });
    const auto got = rig.call(GetRequest{ id });
    REQUIRE_FALSE(got.status);
    CHECK(text(std::get<GetReply>(got.body).value) == "hunter2");
}

TEST_CASE("Changing the recovery key: a wrong retype asks again; a new key is generated, shown, and the old one fails")
{
    Rig rig;
    letIn(rig);
    const SecretId id = rig.store("ssh", "hunter2");
    const std::string wrong = "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AA";
    // The recovery key replaced (a change is a removal): the passphrase kept is entered again, the recovery key
    // retyped wrong, then a new one asked for and shown.
    rig.bqs->answer(
            { consent(Consent::AllowOnce), pin("new passphrase"), pin(wrong), pin(""), consent(Consent::AllowOnce) });
    CHECK(set(rig, { keep(0), keep(2), added(kCustodyRecovery) }) == Errc{});
    const auto seen = drawn(rig.bqs->seen(6));
    REQUIRE(prompts(seen)
            == std::vector<uint16_t>{ kConfirmCustodyPrompt, kNewSecretPrompt, kRecoveryChoicePrompt,
                                      kRecoveryChoicePrompt, kShowSecretPrompt });
    CHECK(seen[1].custody == kCustodyPassphrase);
    CHECK_FALSE(seen[2].again);
    CHECK(seen[3].again);
    const std::string shown = seen[4].text;
    CHECK(shown.size() == custody::kRecoveryTextSize);
    CHECK(shown != rig.vault.recoveryText);

    const Bytes now = file(rig);
    CHECK(types(now) == std::vector<uint16_t>{ 2, 4, 5 });
    CHECK(byRecovery(now, rig.vault.recoveryText).size() == 0); // the old key opens nothing
    const SecureBuffer master = byRecovery(now, shown);
    REQUIRE(master.size() == vault::kMasterSize);
    CHECK(valueOf(now, master, "exe:/usr/bin/a", id) == "hunter2");
    const vault::Outer o = outer(now);
    auto viaPassphrase =
            custody::passphraseUnwrap(view("new passphrase"), recipient(o, vault::kTypePassphrase), o.header.id);
    REQUIRE(viaPassphrase);
    CHECK(crypto::equal(viaPassphrase->span(), master.span()));
    CHECK_FALSE(custody::passphraseUnwrap(view(kPassphrase), recipient(o, vault::kTypePassphrase), o.header.id));
}

TEST_CASE("A cancel at any step writes nothing and keeps the master")
{
    // The passphrase and the recovery key both replaced: confirm, new passphrase, retype-or-new (new), show.
    const std::vector<uint16_t> steps{ kConfirmCustodyPrompt, kNewSecretPrompt, kRecoveryChoicePrompt,
                                       kShowSecretPrompt };
    for (size_t at = 0; at < steps.size(); ++at) {
        CAPTURE(at);
        Rig rig;
        letIn(rig);
        const SecretId id = rig.store("ssh", "hunter2");
        const Bytes before = file(rig);
        const Scripted yes[] = { consent(Consent::AllowOnce), pin("p"), pin(""), consent(Consent::AllowOnce) };
        const Scripted no[] = { consent(Consent::Deny), cancel(), cancel(), consent(Consent::Deny) };
        for (size_t k = 0; k < at; ++k)
            rig.bqs->answer({ yes[k] });
        rig.bqs->answer({ no[at] });
        Audit audit;
        CHECK(set(rig, { keep(0), added(kCustodyPassphrase), added(kCustodyRecovery) }) == Errc::Policy);
        const auto seen = prompts(rig.bqs->seen(at + 1));
        CHECK(seen == std::vector<uint16_t>(steps.begin(), steps.begin() + static_cast<ptrdiff_t>(at) + 1));
        CHECK(file(rig) == before);
        CHECK(audit.lines().find("rotated=yes recovery=- result=policy") != std::string::npos);
        const auto value = rig.call(ManagerGetRequest{ id }, kManager); // the old master still serves
        REQUIRE_FALSE(value.status);
        CHECK(text(std::get<GetReply>(value.body).value) == "hunter2");
    }
}

TEST_CASE("Lists that cannot be: refused before any prompt, nothing written")
{
    Rig rig; // card-shaped 82, recovery, passphrase; no card reader, no TPM
    letIn(rig);
    const Bytes before = file(rig);
    struct Case
    {
        const char *what;
        std::vector<CustodyItem> items;
        Errc error;
    };
    const Case cases[] = {
        { "a recipient kept twice", { keep(0), keep(0) }, Errc::Malformed },
        { "a recipient the vault does not have", { keep(0), keep(3) }, Errc::Malformed },
        { "two passphrases", { keep(0), keep(2), added(kCustodyPassphrase) }, Errc::Malformed },
        { "two recovery keys", { keep(1), added(kCustodyRecovery) }, Errc::Malformed },
        { "a card slot twice", { keep(0), added(kCustodyPiv, 0x82, "again") }, Errc::Malformed },
        { "a slot that is not retired", { keep(0), added(kCustodyPiv, 0x9A, "auth") }, Errc::Malformed },
        { "a new card without a reader",
          { keep(0), keep(1), keep(2), added(kCustodyPiv, 0x83, {}) },
          Errc::Unsupported },
        { "a TPM this machine lacks", { keep(0), keep(1), keep(2), added(kCustodyTpm) }, Errc::Unsupported },
    };
    for (const Case &c : cases) {
        CAPTURE(c.what);
        CHECK(set(rig, c.items) == c.error);
    }
    CHECK(prompts(rig.bqs->seen()).empty());
    CHECK(file(rig) == before);
    // The last custody cannot go: the list has at least one item (the codec refuses an empty one).
    std::vector<uint8_t> out(kMaxMessage);
    CHECK_FALSE(encodeRequest(out, 1, CustodySetRequest{}));
}

TEST_CASE("CardInfo: behind the gate only, before any vault and while locked; GET METADATA, no PIN")
{
    FakeCard card;
    card.others = { { 0x83, 0x11 }, { 0x84, 0x14 } };
    Rig rig(false, &card); // no vault
    CHECK(rig.callError(CardInfoRequest{}) == Errc::Policy); // a program
    CHECK(card.opens == 0);
    rig.bqs->launched(kInode, std::string(kManagerExe));
    const auto r = rig.call(CardInfoRequest{}, kManager);
    REQUIRE_FALSE(r.status);
    const auto &info = std::get<CardInfoReply>(r.body);
    CHECK(info.present);
    REQUIRE(info.keys.size() == 3);
    CHECK((info.keys[0].slot == 0x82 && info.keys[0].alg == 0x14));
    CHECK((info.keys[1].slot == 0x83 && info.keys[1].alg == 0x11));
    CHECK((info.keys[2].slot == 0x84 && info.keys[2].alg == 0x14));
    CHECK(card.verifies == 0);
    CHECK(card.resets == 0);
    CHECK(card.tries == FakeCard::kMaxTries);
    CHECK(prompts(rig.bqs->seen()).empty()); // no unlock, no grant

    card.present = false;
    const auto absent = rig.call(CardInfoRequest{}, kManager);
    REQUIRE_FALSE(absent.status);
    CHECK_FALSE(std::get<CardInfoReply>(absent.body).present);
    CHECK(std::get<CardInfoReply>(absent.body).keys.empty());

    // Status says whether a TPM custody can be made: this rig has no TPM.
    CHECK_FALSE(std::get<StatusReply>(rig.call(StatusRequest{}).body).tpm);
}

#ifdef BSECRET_HAVE_TPM
TEST_CASE("The TPM through CustodySet (swtpm): added with a PIN; through a new master entered again, a new object")
{
    const char *tcti = std::getenv("BSECRET_TPM_TCTI");
    if (!tcti || !std::string_view(tcti).starts_with("swtpm:")) {
        MESSAGE("no BSECRET_TPM_TCTI swtpm: skipped (tests/with-swtpm.sh runs it)");
        return;
    }
    Rig rig(true, nullptr, std::string(tcti));
    CHECK(std::get<StatusReply>(rig.call(StatusRequest{}).body).tpm);
    letIn(rig);
    rig.bqs->answer({ consent(Consent::AllowOnce), pin("1234") });
    CHECK(set(rig, { added(kCustodyTpm), keep(0), keep(1), keep(2) }) == Errc{});
    CHECK(prompts(rig.bqs->seen(2)) == std::vector<uint16_t>{ kConfirmCustodyPrompt, kNewSecretPrompt });
    const Bytes added = file(rig);
    const vault::Outer a = outer(added);
    auto m = tpm::unwrap(tcti, view("1234"), recipient(a, vault::kTypeTpm), a.header.id);
    REQUIRE(m);
    CHECK(crypto::equal(m->span(), rig.vault.master.span())); // the master kept

    // The passphrase removed: the TPM kept is entered again (a new PIN, a new sealed object).
    rig.bqs->clear();
    rig.bqs->answer({ consent(Consent::AllowOnce), pin("5678"), pin(rig.vault.recoveryText) });
    CHECK(set(rig, { keep(0), keep(1), keep(2) }) == Errc{});
    CHECK(prompts(rig.bqs->seen(3))
          == std::vector<uint16_t>{ kConfirmCustodyPrompt, kNewSecretPrompt, kRecoveryChoicePrompt });
    const Bytes now = file(rig);
    const vault::Outer o = outer(now);
    CHECK(recipient(o, vault::kTypeTpm).body != recipient(a, vault::kTypeTpm).body);
    auto fresh = tpm::unwrap(tcti, view("5678"), recipient(o, vault::kTypeTpm), o.header.id);
    REQUIRE(fresh);
    CHECK(crypto::equal(fresh->span(), byRecovery(now, rig.vault.recoveryText).span()));
    // The old object and its PIN still open the old file's master, which opens nothing new.
    CHECK(vault::openVault(now, key(*m)).error().code == Errc::AuthFailed);
}
#endif
