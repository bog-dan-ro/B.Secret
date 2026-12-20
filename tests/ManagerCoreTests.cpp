// SPDX-License-Identifier: GPL-3.0-or-later
// The manager's operations in the core (handoff 10, docs/manager.md): the gate (the installed manager, the broker's
// check clean, B.QS's launch record), the grant (one ManagerAccess prompt until lock), and each operation on every
// owner's entries, with its audit lines.
#include "CoreRig.hpp"
#include "base/Audit.hpp"

#include <doctest/doctest.h>

#include <fcntl.h>
#include <fstream>
#include <set>
#include <sstream>

using namespace bsecret;
using namespace bsecret::test;

namespace {

constexpr uint64_t kInode = 0x4d47;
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

// The audit lines the core writes to stderr meanwhile (BSECRET_AUDIT's default before open()).
struct Audit
{
    std::string path = "/tmp/bsecret-manager-audit-XXXXXX";
    int saved = -1;
    Audit()
    {
        const int fd = mkstemp(path.data());
        REQUIRE(fd >= 0);
        std::fflush(stderr);
        saved = dup(2);
        dup2(fd, 2);
        ::close(fd);
    }
    std::string lines()
    {
        std::fflush(stderr);
        std::ifstream in(path);
        std::stringstream s;
        s << in.rdbuf();
        return s.str();
    }
    ~Audit()
    {
        std::fflush(stderr);
        dup2(saved, 2);
        ::close(saved);
        ::unlink(path.c_str());
    }
};

// A manager rig: unlocked, B.QS's record for the manager, the grant given.
struct ManagerRig : Rig
{
    ManagerRig()
    {
        unlock();
        bqs->launched(kInode, std::string(kManagerExe));
        bqs->answer({ consent(Consent::AllowOnce) });
        REQUIRE_FALSE(call(ManagerListRequest{}, kManager).status);
        bqs->clear();
    }
    ManagerListReply list(uint32_t from = 0)
    {
        const auto r = call(ManagerListRequest{ from }, kManager);
        REQUIRE_FALSE(r.status);
        return std::get<ManagerListReply>(r.body);
    }
    std::string value(const SecretId &id)
    {
        const auto r = call(ManagerGetRequest{ id }, kManager);
        REQUIRE_FALSE(r.status);
        return text(std::get<GetReply>(r.body).value);
    }
    SecretId put(const ManagerPutRequest &request)
    {
        const auto r = call(request, kManager);
        REQUIRE_FALSE(r.status);
        return std::get<StoreReply>(r.body).id;
    }
    Errc change(ManagerAction action, std::vector<SecretId> ids, std::string_view collection = {})
    {
        const auto r = call(ManagerChangeRequest{ action, collection, std::move(ids) }, kManager);
        return r.status ? r.status->code : Errc{};
    }
};

ManagerPutRequest newEntry(std::string_view owner, std::string_view collection, std::string_view label,
                           std::string_view value, Attributes attributes = {})
{
    return { {}, kPutAll, owner, collection, label, std::move(attributes), "text/plain", view(value) };
}

ManagerPutRequest change(const SecretId &id, uint8_t mask)
{
    ManagerPutRequest r;
    r.id = id;
    r.mask = mask;
    return r;
}

const ManagerItem *find(const ManagerListReply &l, const SecretId &id)
{
    const auto it = std::ranges::find_if(l.items, [&](const ManagerItem &i) { return i.id == id; });
    return it == l.items.end() ? nullptr : &*it;
}

} // namespace

TEST_CASE("The gate: only the installed manager, clean, that B.QS started — refused before any unlock prompt")
{
    Rig rig; // locked
    rig.bqs->launched(kInode, std::string(kManagerExe));
    Audit audit;

    Who other = kManager; // another program, clean and launched
    other.owner = "exe:/usr/bin/a";
    other.exe = "/usr/bin/a";
    rig.bqs->launched(0x77, "/usr/bin/a");
    other.inode = 0x77;
    CHECK(rig.callError(ManagerListRequest{}, other) == Errc::Policy);

    Who preloaded = kManager; // the manager's executable with code from the home mapped
    preloaded.sso = identity::Clean::Mapping;
    CHECK(rig.callError(ManagerListRequest{}, preloaded) == Errc::Policy);
    Who unchecked = kManager;
    unchecked.sso = identity::Clean::NotChecked;
    CHECK(rig.callError(ManagerGetRequest{}, unchecked) == Errc::Policy);

    Who started = kManager; // started by a script or a terminal: no launch record for this process
    started.inode = 0x99;
    CHECK(rig.callError(ManagerChangeRequest{ ManagerAction::Delete, {}, { SecretId{} } }, started) == Errc::Policy);

    // None of them made B.QS ask for the vault (or anything): only Launch queries were sent.
    CHECK(prompts(rig.bqs->seen()).empty());
    CHECK(rig.core->locked());
    const std::string lines = audit.lines();
    CHECK(lines.find("refused reason=manager exe=/usr/bin/a sso=yes") != std::string::npos);
    CHECK(lines.find("refused reason=manager exe=/usr/bin/bsecret-manager sso=mapping") != std::string::npos);
    CHECK(lines.find("refused reason=manager exe=/usr/bin/bsecret-manager sso=yes") != std::string::npos);
}

TEST_CASE("The grant: unlock, then one ManagerAccess prompt for this manager process until the vault locks")
{
    Rig rig;
    rig.bqs->launched(kInode, std::string(kManagerExe));
    Audit audit;

    // Locked: the card (here the recovery key) first, then the manager's prompt; deny gives nothing.
    rig.bqs->answer({ pin(rig.vault.recoveryText), consent(Consent::Deny) });
    CHECK(rig.callError(ManagerListRequest{}, kManager) == Errc::Policy);
    auto seen = rig.bqs->seen(3);
    CHECK(prompts(seen) == std::vector<uint16_t>{ kUnlockPrompt, kManagerAccessPrompt });
    REQUIRE(seen.size() >= 3);
    CHECK(std::ranges::find_if(seen, [](const Seen &s) { return s.type == kManagerAccessPrompt; })->exe == kManagerExe);

    rig.bqs->clear();
    rig.bqs->answer({ consent(Consent::AllowOnce) });
    CHECK_FALSE(rig.call(ManagerListRequest{}, kManager).status); // still unlocked: only the manager's prompt
    CHECK(prompts(rig.bqs->seen(1)) == std::vector<uint16_t>{ kManagerAccessPrompt });
    rig.bqs->clear();
    CHECK_FALSE(rig.call(ManagerListRequest{}, kManager).status); // granted: no prompt
    CHECK_FALSE(rig.call(ManagerGetRequest{ rig.store("x", "y") }, kManager).status);
    CHECK(prompts(rig.bqs->seen()).empty());

    // Another manager process (another pidfd inode, launched too) is asked again.
    Who second = kManager;
    second.inode = kInode + 1;
    rig.bqs->launched(second.inode, std::string(kManagerExe));
    rig.bqs->answer({ consent(Consent::AllowOnce) });
    CHECK_FALSE(rig.call(ManagerListRequest{}, second).status);
    CHECK(prompts(rig.bqs->seen(1)) == std::vector<uint16_t>{ kManagerAccessPrompt });

    // A lock ends the grant: the vault and the manager's prompt again.
    rig.bqs->clear();
    CHECK_FALSE(rig.call(LockRequest{}).status);
    rig.bqs->answer({ pin(rig.vault.recoveryText), consent(Consent::AllowOnce) });
    CHECK_FALSE(rig.call(ManagerListRequest{}, second).status);
    CHECK(prompts(rig.bqs->seen(3)) == std::vector<uint16_t>{ kUnlockPrompt, kManagerAccessPrompt });
    CHECK(rig.bqs->unanswered() == 0);
    const std::string lines = audit.lines();
    CHECK(lines.find("manager exe=/usr/bin/bsecret-manager decision=denied") != std::string::npos);
    CHECK(lines.find("manager exe=/usr/bin/bsecret-manager decision=granted") != std::string::npos);
    CHECK(lines.find("manager-list exe=/usr/bin/bsecret-manager entries=") != std::string::npos);
}

TEST_CASE("ManagerList: every owner's entries with owner, mark and metadata; pages that fit 64 KiB")
{
    ManagerRig rig;
    const SecretId a = rig.store("mail", "hunter2", kA, { { "server", "imap" } });
    const SecretId b = rig.store("ssh", "pw", kB);
    auto l = rig.list();
    CHECK(l.total == 2);
    CHECK(l.next == 2);
    CHECK(l.epoch == rig.vault.reopen().epoch);
    const ManagerItem *ia = find(l, a);
    const ManagerItem *ib = find(l, b);
    REQUIRE(ia);
    REQUIRE(ib);
    CHECK(ia->owner == kA.owner);
    CHECK(ia->label == "mail");
    CHECK(ia->collection == "login");
    REQUIRE(ia->attributes.size() == 1);
    CHECK(ia->attributes[0].value == "imap");
    CHECK(ib->owner == kB.owner);
    CHECK(ia->policy == 0);

    // Many large entries: several replies, each under 64 KiB, together all of them in vault order.
    const std::string big(3000, 'L');
    for (int i = 0; i < 60; ++i)
        rig.store(big + std::to_string(i), "v", kA, { { "n", std::to_string(i) } });
    std::vector<SecretId> seen;
    uint32_t from = 0;
    int replies = 0;
    for (;;) {
        const auto page = rig.list(from);
        CHECK(page.total == 62);
        CHECK(page.next > from);
        for (const ManagerItem &i : page.items)
            seen.push_back(i.id);
        ++replies;
        from = page.next;
        if (page.next == page.total)
            break;
    }
    CHECK(replies >= 3);
    CHECK(seen.size() == 62);
    CHECK(std::set<SecretId>(seen.begin(), seen.end()).size() == 62);
    CHECK(rig.list(500).items.empty()); // beyond the end: nothing, next = total
    CHECK(rig.list(500).next == 62);
}

TEST_CASE("ManagerGet releases any owner's value without a consent prompt; logged as decision=manager")
{
    ManagerRig rig;
    const SecretId b = rig.store("ssh", "pw-of-b", kB);
    Audit audit;
    CHECK(rig.value(b) == "pw-of-b");
    CHECK(prompts(rig.bqs->seen()).empty());
    CHECK(rig.call(ManagerGetRequest{ SecretId{ 1 } }, kManager).status->code == Errc::NotFound);
    const std::string lines = audit.lines();
    CHECK(lines.find("get exe=/usr/bin/b id=" + audit::hex(b) + " decision=manager result=ok") != std::string::npos);
    CHECK(lines.find("pw-of-b") == std::string::npos);
}

TEST_CASE("ManagerPut: a new entry for a program or for the manager itself; that program reads it with consent")
{
    ManagerRig rig;
    Audit audit;
    const SecretId forB = rig.put(newEntry(kB.owner, "web", "token", "tok-123", { { "host", "example" } }));
    const SecretId personal = rig.put(newEntry(kManager.owner, "personal", "bank", "pin-4321"));

    // B finds it as its own and gets it after the usual consent; A does not see it.
    const auto search = rig.call(SearchRequest{ "web", {} }, kB);
    REQUIRE_FALSE(search.status);
    REQUIRE(std::get<SearchReply>(search.body).items.size() == 1);
    CHECK(std::get<SearchReply>(search.body).items[0].id == forB);
    rig.bqs->answer({ consent(Consent::AllowOnce) });
    const auto got = rig.call(GetRequest{ forB }, kB);
    REQUIRE_FALSE(got.status);
    CHECK(text(std::get<GetReply>(got.body).value) == "tok-123");
    CHECK(rig.callError(GetRequest{ forB }, kA) == Errc::NotFound);
    CHECK(rig.value(personal) == "pin-4321");
    CHECK(find(rig.list(), personal)->owner == kManager.owner);
    CHECK(audit.lines().find("store exe=/usr/bin/b id=" + audit::hex(forB) + " by=manager result=ok")
          != std::string::npos);

    // Refused: a relative or non-exe owner, duplicate attribute names, metadata beyond the bound.
    CHECK(rig.call(newEntry("exe:usr/bin/b", "g", "l", "v"), kManager).status->code == Errc::Malformed);
    CHECK(rig.call(newEntry("uid:1000", "g", "l", "v"), kManager).status->code == Errc::Malformed);
    CHECK(rig.call(newEntry(kB.owner, "g", "l", "v", { { "a", "1" }, { "a", "2" } }), kManager).status->code
          == Errc::Malformed);
    const std::string huge(kMaxMetadata, 'x');
    CHECK(rig.call(newEntry(kB.owner, "g", huge, "v"), kManager).status->code == Errc::Malformed);
}

TEST_CASE("ManagerPut changes an entry in place; a new owner gets it re-encrypted and without the old mark")
{
    ManagerRig rig;
    const SecretId id = rig.store("mail", "hunter2", kA);
    auto relabel = change(id, kPutLabel | kPutCollection | kPutAttributes);
    relabel.label = "mail (work)";
    relabel.collection = "work";
    relabel.attributes = { { "server", "imap.work" } };
    CHECK(rig.put(relabel) == id);
    const ManagerListReply afterRelabel = rig.list();
    const ManagerItem *i = find(afterRelabel, id);
    REQUIRE(i);
    CHECK(i->label == "mail (work)");
    CHECK(i->collection == "work");
    CHECK(i->attributes[0].value == "imap.work");
    CHECK(rig.value(id) == "hunter2"); // the value untouched

    auto revalue = change(id, kPutValue);
    revalue.contentType = "text/plain";
    revalue.value = view("correct-horse");
    rig.put(revalue);
    CHECK(rig.value(id) == "correct-horse");

    // Mark it "always" through the vault itself (as the consent prompt would), then give it to B.
    {
        vault::Vault v = rig.vault.reopen();
        for (vault::Entry &e : v.entries) {
            if (e.id == id)
                e.policy |= vault::kPolicyAlways;
        }
        auto bytes = vault::writeVault(v, key(rig.vault.master));
        REQUIRE(bytes);
        REQUIRE(vault::writeVaultFile(rig.vault.dir, *bytes));
        CHECK_FALSE(rig.call(LockRequest{}).status);
        rig.bqs->answer({ pin(rig.vault.recoveryText), consent(Consent::AllowOnce) });
        REQUIRE(find(rig.list(), id)->policy == vault::kPolicyAlways);
        rig.bqs->clear();
    }
    auto give = change(id, kPutOwner);
    give.owner = kB.owner;
    rig.put(give);
    const ManagerListReply afterGive = rig.list();
    const ManagerItem *moved = find(afterGive, id);
    REQUIRE(moved);
    CHECK(moved->owner == kB.owner);
    CHECK(moved->policy == 0);
    CHECK(rig.value(id) == "correct-horse");
    CHECK(rig.callError(ItemRequest{ id }, kA) == Errc::NotFound);
    rig.bqs->answer({ consent(Consent::AllowOnce) });
    const auto got = rig.call(GetRequest{ id }, kB);
    REQUIRE_FALSE(got.status);
    CHECK(text(std::get<GetReply>(got.body).value) == "correct-horse");
    // In the file too: B's key opens it, which getSecret checks with B as the owner.
    const vault::Vault v = rig.vault.reopen();
    auto value = vault::getSecret(v, key(rig.vault.master), view(kB.owner), id);
    REQUIRE(value);
    CHECK(text(value->span()) == "correct-horse");
    CHECK_FALSE(vault::getSecret(v, key(rig.vault.master), view(kA.owner), id));

    CHECK(rig.call(change(SecretId{ 7 }, kPutLabel), kManager).status->code == Errc::NotFound);
}

TEST_CASE("ManagerChange: delete, un-mark, move to a group — all or none, one commit")
{
    ManagerRig rig;
    const SecretId a = rig.store("mail", "1", kA);
    const SecretId b = rig.store("ssh", "2", kB);
    const SecretId c = rig.store("web", "3", kB);
    const uint64_t epoch = rig.vault.reopen().epoch;
    Audit audit;

    CHECK(rig.change(ManagerAction::SetCollection, { a, b }, "work") == Errc{});
    CHECK(rig.vault.reopen().epoch == epoch + 1);
    CHECK(find(rig.list(), a)->collection == "work");
    CHECK(find(rig.list(), b)->collection == "work");
    CHECK(find(rig.list(), c)->collection == "login");

    // An unknown id or a repeated one changes nothing.
    CHECK(rig.change(ManagerAction::Delete, { a, SecretId{ 9 } }) == Errc::NotFound);
    CHECK(rig.change(ManagerAction::Delete, { a, a }) == Errc::Malformed);
    CHECK(find(rig.list(), a));
    CHECK(rig.vault.reopen().epoch == epoch + 1);

    CHECK(rig.change(ManagerAction::Delete, { a, c }) == Errc{});
    const auto l = rig.list();
    CHECK_FALSE(find(l, a));
    CHECK_FALSE(find(l, c));
    CHECK(find(l, b));
    CHECK(rig.callError(GetRequest{ a }, kA) == Errc::NotFound);
    CHECK(rig.change(ManagerAction::Unmark, { b }) == Errc{});
    const std::string lines = audit.lines();
    CHECK(lines.find("update exe=/usr/bin/a id=" + audit::hex(a) + " by=manager result=ok") != std::string::npos);
    CHECK(lines.find("delete exe=/usr/bin/a id=" + audit::hex(a) + " by=manager result=ok") != std::string::npos);
    CHECK(lines.find("delete exe=/usr/bin/b id=" + audit::hex(c) + " by=manager result=ok") != std::string::npos);
    CHECK(lines.find("unmark exe=/usr/bin/b id=" + audit::hex(b) + " by=manager result=ok") != std::string::npos);
}

TEST_CASE("Store and Update keep every entry's metadata under kMaxMetadata, so each fits one listing reply")
{
    Rig rig;
    rig.unlock();
    const std::string label(kMaxMetadata - 100, 'l');
    CHECK(rig.call(StoreRequest{ false, "c", label, {}, "t", view("v") }).status == std::nullopt);
    const std::string over(kMaxMetadata, 'l');
    CHECK(rig.callError(StoreRequest{ false, "c", over, {}, "t", view("v") }) == Errc::Malformed);
    const SecretId id = rig.store("x", "y");
    CHECK(rig.callError(UpdateRequest{ id, kUpdateLabel, over, {}, {}, {} }) == Errc::Malformed);
}
