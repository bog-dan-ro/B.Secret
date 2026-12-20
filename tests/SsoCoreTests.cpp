// SPDX-License-Identifier: GPL-3.0-or-later
// Single sign-on in the core (handoff 05, A3; docs/sso.md): the switch, the mark, and every condition of a
// silent release — on, marked, the broker's check clean, and B.QS's launch record for that very process
// naming its executable. The broker's word comes in the Forward (Who), B.QS's from the fake's launch table.
#include "CoreRig.hpp"

#include <doctest/doctest.h>

using namespace bsecret;
using namespace bsecret::test;

namespace {

constexpr uint64_t kInode = 0x5150;

Who clean(Who who, uint64_t inode = kInode)
{
    who.inode = inode;
    who.sso = identity::Clean::Yes;
    return who;
}

std::vector<uint16_t> types(const std::vector<Seen> &seen)
{
    std::vector<uint16_t> t;
    for (const Seen &s : seen) {
        if (s.type != kStateNote)
            t.push_back(s.type);
    }
    return t;
}

bool ssoOn(Rig &rig)
{
    const auto r = rig.call(StatusRequest{});
    REQUIRE_FALSE(r.status);
    return std::get<StatusReply>(r.body).sso;
}

void turnOn(Rig &rig)
{
    rig.bqs->answer({ consent(Consent::AllowOnce) });
    REQUIRE_FALSE(rig.call(SsoRequest{ true }).status);
    rig.bqs->clear();
}

std::string value(const DecodedReply &r)
{
    REQUIRE_FALSE(r.status);
    return text(std::get<GetReply>(r.body).value);
}

} // namespace

TEST_CASE("The switch: on only after B.QS confirms, off at once; Status and the vault file say so")
{
    Rig rig;
    rig.unlock();
    CHECK_FALSE(ssoOn(rig));

    rig.bqs->answer({ consent(Consent::Deny) });
    CHECK(rig.callError(SsoRequest{ true }) == Errc::Policy);
    auto seen = rig.bqs->seen(1);
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].type == kConfirmSsoPrompt);
    CHECK(seen[0].exe == kA.exe);
    CHECK_FALSE(ssoOn(rig));

    rig.bqs->clear();
    rig.bqs->answer({ consent(Consent::AllowOnce) });
    CHECK_FALSE(rig.call(SsoRequest{ true }).status);
    CHECK(ssoOn(rig));
    auto file = vault::readVaultFile(rig.vault.dir);
    REQUIRE(file);
    auto outer = vault::readOuter(*file);
    REQUIRE(outer);
    CHECK(outer->header.flags == vault::kFlagSso);
    CHECK_FALSE(rig.call(SsoRequest{ true }).status); // already on: no prompt
    CHECK(rig.bqs->seen().size() == 1);

    rig.bqs->clear();
    CHECK_FALSE(rig.call(SsoRequest{ false }).status); // off: no prompt
    CHECK(rig.bqs->seen().empty());
    CHECK_FALSE(ssoOn(rig));
    file = vault::readVaultFile(rig.vault.dir);
    REQUIRE(file);
    CHECK(vault::readOuter(*file)->header.flags == 0);

    // While locked, Status reads the flag from the header; turning it on needs the vault open (it writes).
    turnOn(rig);
    CHECK_FALSE(rig.call(LockRequest{}).status);
    rig.bqs->clear();
    CHECK(ssoOn(rig));
    CHECK(types(rig.bqs->seen()).empty()); // the lock's note may arrive late: prompts only
    CHECK(rig.bqs->unanswered() == 0);
}

TEST_CASE("Always for this program: offered to a launched clean program, then silent; lock asks for the card")
{
    Rig rig;
    rig.unlock();
    turnOn(rig);
    const SecretId id = rig.store("mail", "hunter2");
    const Who a = clean(kA);
    rig.bqs->launched(kInode, kA.exe);

    rig.bqs->answer({ consent(Consent::AllowAlways) });
    CHECK(value(rig.call(GetRequest{ id }, a)) == "hunter2");
    auto seen = rig.bqs->seen(2);
    CHECK(types(seen) == std::vector<uint16_t>{ kLaunchQuery, kConsentPrompt });
    REQUIRE(seen.size() == 2);
    CHECK(seen[0].inode == kInode);
    CHECK(seen[1].always);

    rig.bqs->clear();
    CHECK(value(rig.call(GetRequest{ id }, a)) == "hunter2"); // silent: only B.QS's record was asked
    CHECK(types(rig.bqs->seen(1)) == std::vector<uint16_t>{ kLaunchQuery });

    // The mark is in the vault: it survives a lock (which asks for the vault again, not for consent).
    CHECK_FALSE(rig.call(LockRequest{}).status);
    rig.bqs->clear();
    rig.bqs->answer({ pin(rig.vault.recoveryText) });
    CHECK(value(rig.call(GetRequest{ id }, a)) == "hunter2");
    CHECK(types(rig.bqs->seen(2)) == std::vector<uint16_t>{ kUnlockPrompt, kLaunchQuery });
    CHECK(rig.bqs->unanswered() == 0);
}

TEST_CASE("Every failed condition falls back to the prompt, which then offers no 'always'")
{
    Rig rig;
    rig.unlock();
    turnOn(rig);
    const SecretId id = rig.store("mail", "hunter2");
    rig.bqs->launched(kInode, kA.exe);
    rig.bqs->answer({ consent(Consent::AllowAlways) });
    REQUIRE(value(rig.call(GetRequest{ id }, clean(kA))) == "hunter2"); // marked

    struct Case
    {
        const char *name;
        Who who;
        std::vector<uint16_t> prompts;
    };
    Who traced = clean(kA);
    traced.sso = identity::Clean::Traced;
    Who unchecked = kA; // a Forward the broker did not check (NotChecked)
    unchecked.inode = kInode;
    rig.bqs->launched(kInode + 1, "/usr/bin/sh"); // B.QS started a wrapper or a script, which runs /usr/bin/a now
    const Case cases[] = {
        { "traced", traced, { kConsentPrompt } },
        { "not checked", unchecked, { kConsentPrompt } },
        { "no launch record", clean(kA, kInode + 2), { kLaunchQuery, kConsentPrompt } },
        { "record for another program", clean(kA, kInode + 1), { kLaunchQuery, kConsentPrompt } },
    };
    for (const Case &c : cases) {
        CAPTURE(c.name);
        rig.bqs->clear();
        rig.bqs->answer({ consent(Consent::AllowOnce) });
        CHECK(value(rig.call(GetRequest{ id }, c.who)) == "hunter2");
        const auto seen = rig.bqs->seen(c.prompts.size());
        CHECK(types(seen) == c.prompts);
        REQUIRE_FALSE(seen.empty());
        CHECK_FALSE(seen.back().always);
    }

    // "Always" where the prompt did not offer it: B.QS broke the protocol; nothing is released.
    rig.bqs->clear();
    rig.bqs->answer({ consent(Consent::AllowAlways) });
    CHECK(rig.callError(GetRequest{ id }, traced) == Errc::Malformed);

    // Off: no record is asked, the prompt offers no "always"; on again: the mark is still there.
    CHECK_FALSE(rig.call(SsoRequest{ false }).status);
    rig.bqs->clear();
    rig.bqs->answer({ consent(Consent::AllowOnce) });
    CHECK(value(rig.call(GetRequest{ id }, clean(kA))) == "hunter2");
    CHECK(types(rig.bqs->seen(1)) == std::vector<uint16_t>{ kConsentPrompt });
    CHECK_FALSE(rig.bqs->seen().back().always);
    turnOn(rig);
    CHECK(value(rig.call(GetRequest{ id }, clean(kA))) == "hunter2");
    CHECK(types(rig.bqs->seen(1)) == std::vector<uint16_t>{ kLaunchQuery });

    // An unmarked entry of the same clean, launched program: the prompt, with "always".
    const SecretId fresh = rig.store("other", "s3cret", kA, { { "service", "imap" } });
    rig.bqs->clear();
    rig.bqs->answer({ consent(Consent::AllowOnce) });
    CHECK(value(rig.call(GetRequest{ fresh }, clean(kA))) == "s3cret");
    const auto seen = rig.bqs->seen(2);
    CHECK(types(seen) == std::vector<uint16_t>{ kLaunchQuery, kConsentPrompt });
    CHECK(seen.back().always);
    CHECK(rig.bqs->unanswered() == 0);
}

TEST_CASE("The mark: Store with replace keeps it, Update keeps it, a new entry has none")
{
    Rig rig;
    rig.unlock();
    turnOn(rig);
    rig.bqs->launched(kInode, kA.exe);
    const SecretId id = rig.store("mail", "one");
    rig.bqs->answer({ consent(Consent::AllowAlways) });
    REQUIRE(value(rig.call(GetRequest{ id }, clean(kA))) == "one");

    // libsecret stores a changed password with replace: the new entry keeps the user's "always".
    const SecretId replaced = rig.store("mail", "two", kA, { { "service", "ssh" } }, true);
    CHECK(replaced != id);
    rig.bqs->clear();
    CHECK(value(rig.call(GetRequest{ replaced }, clean(kA))) == "two");
    CHECK(types(rig.bqs->seen(1)) == std::vector<uint16_t>{ kLaunchQuery });

    CHECK_FALSE(rig.call(UpdateRequest{ replaced, kUpdateValue, {}, {}, "text/plain", view("three") }).status);
    rig.bqs->clear();
    CHECK(value(rig.call(GetRequest{ replaced }, clean(kA))) == "three");
    CHECK(types(rig.bqs->seen(1)) == std::vector<uint16_t>{ kLaunchQuery });

    // Without replace: a second entry, unmarked.
    const SecretId added = rig.store("mail", "four");
    rig.bqs->clear();
    rig.bqs->answer({ consent(Consent::AllowOnce) });
    CHECK(value(rig.call(GetRequest{ added }, clean(kA))) == "four");
    CHECK(types(rig.bqs->seen(2)) == std::vector<uint16_t>{ kLaunchQuery, kConsentPrompt });

    // Another program's entries are its own: B cannot reach A's, marked or not.
    CHECK(rig.callError(GetRequest{ replaced }, clean(kB)) == Errc::NotFound);
    CHECK(rig.bqs->unanswered() == 0);
}
