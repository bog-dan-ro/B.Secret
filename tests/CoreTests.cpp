// SPDX-License-Identifier: GPL-3.0-or-later
// bsecret-core's request handling end to end, without a broker: the test sends Forwards as the broker
// would, and a fake B.QS on a real SOCK_SEQPACKET socketpair answers the prompts from a script. The
// vault has a PIV recipient (skipped: no card reader here), a recovery key and a passphrase.
#include "CoreHarness.hpp"
#include "core/Core.hpp"

#include <chrono>
#include <deque>
#include <filesystem>
#include <mutex>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

using namespace bsecret;
using namespace bsecret::proto;
using namespace bsecret::test;

namespace {

struct Who
{
    std::string owner, exe;
    uint32_t uid = geteuid();
    Ancestor parent{}, grandparent{}; // as the broker found them (views into static strings)
};
const Who kA{ "exe:/usr/bin/a", "/usr/bin/a" };
const Who kB{ "exe:/usr/bin/b", "/usr/bin/b" };

// A core on a VaultDir, with a fake B.QS on its prompt channel; call() is the broker.
struct Rig
{
    VaultDir vault;
    std::unique_ptr<FakeBqs> bqs;
    std::unique_ptr<core::Core> core; // destroyed first: closing its end ends the fake B.QS
    std::deque<Bytes> kept; // replies are views: keep every one alive for the test

    explicit Rig(bool create = true) : vault(create)
    {
        int fds[2];
        REQUIRE(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, fds) == 0);
        bqs = std::make_unique<FakeBqs>(Fd(fds[1]));
        auto prompter = core::Prompter::create(Fd(fds[0]));
        REQUIRE(prompter);
        // The cheapest Argon2id for a passphrase made at enrolment: the blade runs these tests too.
        auto c = core::Core::open(vault.dir, std::move(*prompter), { nullptr, std::nullopt, { 1, 8 } });
        REQUIRE(c);
        core = std::move(*c);
    }
    ~Rig() { core.reset(); }

    DecodedReply call(const Request &request, const Who &who = kA)
    {
        static std::vector<uint8_t> req(kMaxMessage), fwd(kMaxCoreMessage);
        auto message = encodeRequest(req, 1, request);
        REQUIRE(message);
        const Bytes owner = bytesOf(who.owner);
        auto forward =
                encodeForward(fwd, { 9, { owner, who.exe, 1234, who.uid, 0, who.parent, who.grandparent }, *message });
        REQUIRE(forward);
        auto back = core->handleForward(*forward);
        REQUIRE(back);
        auto b = decodeBack(*back);
        REQUIRE(b);
        CHECK(b->conn == 9);
        const Bytes &reply = kept.emplace_back(b->message.begin(), b->message.end());
        core->wipeOutput();
        auto decoded = decodeReply(reply);
        REQUIRE(decoded);
        CHECK(decoded->header.type == static_cast<uint16_t>(opOf(request)));
        return *decoded;
    }
    Errc callError(const Request &request, const Who &who = kA)
    {
        const auto r = call(request, who);
        REQUIRE(r.status);
        return r.status->code;
    }
    SecretId store(std::string_view label, std::string_view value, const Who &who = kA,
                   Attributes attributes = { { "service", "ssh" } }, bool replace = false)
    {
        const auto r =
                call(StoreRequest{ replace, "login", label, std::move(attributes), "text/plain", view(value) }, who);
        REQUIRE_FALSE(r.status);
        return std::get<StoreReply>(r.body).id;
    }
    void unlock()
    {
        bqs->answer({ pin(vault.recoveryText) });
        REQUIRE_FALSE(call(SearchRequest{}).status);
        bqs->seen(2); // the Unlock prompt and the State note
        bqs->clear();
    }
};

} // namespace

TEST_CASE("Status while locked lists the vault's custodies and prompts nothing")
{
    Rig rig;
    const auto r = rig.call(StatusRequest{});
    REQUIRE_FALSE(r.status);
    const auto &s = std::get<StatusReply>(r.body);
    CHECK(s.locked);
    CHECK(s.custodies == std::vector<uint16_t>{ vault::kTypePivP384, vault::kTypeRecovery, vault::kTypePassphrase });
    CHECK(rig.bqs->seen().empty());
}

TEST_CASE("The first request unlocks: recipients in order, the card skipped, a wrong key prompts again")
{
    Rig rig;
    auto wrong = custody::formatRecoveryKey(secure(custody::kRecoveryKeySize, 0x11).span());
    REQUIRE(wrong);
    rig.bqs->answer({ pin("not a recovery key"), pin(text(wrong->span())), pin(rig.vault.recoveryText) });
    const SecretId id = rig.store("ssh key", "hunter2");
    const auto seen = rig.bqs->seen(4);
    REQUIRE(seen.size() == 4);
    for (size_t i = 0; i < 3; ++i) {
        CHECK(seen[i].type == kUnlockPrompt);
        CHECK(seen[i].custody == vault::kTypeRecovery); // not the PIV one: no card reader
        CHECK(seen[i].tries == kTriesUnknown);
    }
    CHECK(seen[3].type == kStateNote);
    CHECK_FALSE(seen[3].locked);
    CHECK_FALSE(rig.core->locked());

    // Persisted: the file opens with the master and holds the entry, at the next epoch.
    const vault::Vault v = rig.vault.reopen();
    REQUIRE(v.entries.size() == 1);
    CHECK(v.entries[0].id == id);
    CHECK(v.entries[0].owner == bytesOf(kA.owner));
    CHECK(v.entries[0].label == "ssh key");
    CHECK(v.epoch == 2);
    const auto st = rig.call(StatusRequest{});
    CHECK_FALSE(std::get<StatusReply>(st.body).locked);
}

TEST_CASE("Cancel moves to the next recipient; cancelling every one answers Policy and stays locked")
{
    {
        Rig rig;
        rig.bqs->answer({ cancel(), pin(kPassphrase) });
        CHECK_FALSE(rig.call(SearchRequest{}).status);
        const auto seen = rig.bqs->seen(3);
        REQUIRE(seen.size() == 3);
        CHECK(seen[0].custody == vault::kTypeRecovery);
        CHECK(seen[1].custody == vault::kTypePassphrase);
        CHECK(seen[2].type == kStateNote);
    }
    {
        Rig rig;
        rig.bqs->answer({ cancel(), cancel() });
        CHECK(rig.callError(SearchRequest{}) == Errc::Policy);
        CHECK(rig.core->locked());
        CHECK(rig.bqs->seen().size() == 2); // two prompts, no State note
    }
}

TEST_CASE("Get asks consent every time; allow until lock lasts until Lock; deny refuses")
{
    Rig rig;
    rig.unlock();
    const SecretId id = rig.store("ssh key", "hunter2");

    rig.bqs->answer({ consent(Consent::AllowOnce) });
    auto r = rig.call(GetRequest{ id });
    REQUIRE_FALSE(r.status);
    CHECK(text(std::get<GetReply>(r.body).value) == "hunter2");
    auto seen = rig.bqs->seen(1);
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].type == kConsentPrompt);
    CHECK(seen[0].exe == kA.exe);
    CHECK(seen[0].label == "ssh key");

    rig.bqs->answer({ consent(Consent::AllowUntilLock) });
    CHECK_FALSE(rig.call(GetRequest{ id }).status); // asked again: the first answer was "once"
    CHECK_FALSE(rig.call(GetRequest{ id }).status); // not asked: until lock
    CHECK(rig.bqs->seen().size() == 2);

    rig.bqs->clear();
    CHECK_FALSE(rig.call(LockRequest{}).status);
    CHECK(rig.core->locked());
    rig.bqs->answer({ pin(rig.vault.recoveryText), consent(Consent::Deny) });
    CHECK(rig.callError(GetRequest{ id }) == Errc::Policy);
    seen = rig.bqs->seen(4);
    REQUIRE(seen.size() == 4);
    CHECK((seen[0].type == kStateNote && seen[0].locked));
    CHECK(seen[1].type == kUnlockPrompt);
    CHECK((seen[2].type == kStateNote && !seen[2].locked));
    CHECK(seen[3].type == kConsentPrompt);
    CHECK(rig.bqs->unanswered() == 0);
}

TEST_CASE("Owners are isolated: another program cannot get, delete, use or find an entry")
{
    Rig rig;
    rig.unlock();
    const SecretId id = rig.store("a's key", "secret");
    CHECK(rig.callError(GetRequest{ id }, kB) == Errc::NotFound);
    CHECK(rig.callError(DeleteRequest{ id }, kB) == Errc::NotFound);
    CHECK(rig.callError(HmacRequest{ id, view("x") }, kB) == Errc::NotFound);
    CHECK(rig.callError(DeriveRequest{ id, {}, 32 }, kB) == Errc::NotFound);
    const auto r = rig.call(SearchRequest{}, kB);
    CHECK(std::get<SearchReply>(r.body).items.empty());
    CHECK(rig.bqs->seen().empty()); // no consent prompt for someone else's entry
    CHECK(rig.vault.reopen().entries.size() == 1);
}

TEST_CASE("Search filters by collection and attributes; Store replace overwrites; Delete persists")
{
    Rig rig;
    rig.unlock();
    const SecretId ssh = rig.store("ssh", "1", kA, { { "service", "ssh" }, { "user", "bogdan" } });
    rig.store("mail", "2", kA, { { "service", "imap" }, { "user", "bogdan" } });
    auto items = [&](const SearchRequest &q) { return std::get<SearchReply>(rig.call(q).body).items; };
    CHECK(items({ "", {} }).size() == 2);
    CHECK(items({ "other", {} }).empty());
    CHECK(items({ "login", { { "user", "bogdan" } } }).size() == 2);
    const auto found = items({ "", { { "service", "ssh" } } });
    REQUIRE(found.size() == 1);
    CHECK(found[0].id == ssh);
    CHECK(found[0].label == "ssh");
    CHECK(found[0].attributes.size() == 2);

    // Same collection and attributes (in another order): replaced, under a new id.
    const SecretId again = rig.store("ssh v2", "3", kA, { { "user", "bogdan" }, { "service", "ssh" } }, true);
    CHECK(again != ssh);
    const auto now = items({ "", { { "service", "ssh" } } });
    REQUIRE(now.size() == 1);
    CHECK(now[0].label == "ssh v2");
    // Without replace, a second entry.
    rig.store("ssh v3", "4", kA, { { "user", "bogdan" }, { "service", "ssh" } });
    CHECK(items({ "", { { "service", "ssh" } } }).size() == 2);
    CHECK(rig.callError(StoreRequest{ false, "login", "dup", { { "a", "1" }, { "a", "2" } }, "t", view("v") })
          == Errc::Malformed);

    CHECK_FALSE(rig.call(DeleteRequest{ again }).status);
    CHECK(rig.callError(DeleteRequest{ again }) == Errc::NotFound);
    CHECK(rig.vault.reopen().entries.size() == 2);
}

TEST_CASE("Unlock only unlocks: the prompt while locked, nothing when unlocked; a cancel is Policy")
{
    Rig rig;
    rig.bqs->answer({ cancel(), cancel() }); // the recovery key, then the passphrase
    CHECK(rig.callError(UnlockRequest{}) == Errc::Policy);
    CHECK(rig.core->locked());
    rig.bqs->clear();
    rig.bqs->answer({ pin(rig.vault.recoveryText) });
    CHECK_FALSE(rig.call(UnlockRequest{}).status);
    CHECK_FALSE(rig.core->locked());
    CHECK(rig.bqs->seen(2).size() == 2); // the prompt and the State note
    rig.bqs->clear();
    CHECK_FALSE(rig.call(UnlockRequest{}).status);
    CHECK(rig.bqs->seen().empty());
    CHECK(rig.vault.reopen().epoch == 1); // nothing written
}

TEST_CASE("Item and Update: the caller's own entry only; Update keeps the id, asks no consent")
{
    Rig rig;
    rig.unlock();
    const SecretId id = rig.store("ssh key", "hunter2");
    const auto stored = std::get<ItemReply>(rig.call(ItemRequest{ id }).body).item;
    CHECK(stored.id == id);
    CHECK(stored.collection == "login");
    CHECK(stored.label == "ssh key");
    REQUIRE(stored.attributes.size() == 1);
    CHECK(stored.contentType == "text/plain");
    CHECK(stored.created == stored.modified);

    // Another program: NotFound for both, and its Update changes nothing.
    CHECK(rig.callError(ItemRequest{ id }, kB) == Errc::NotFound);
    CHECK(rig.callError(UpdateRequest{ id, kUpdateLabel, "mine now", {}, {}, {} }, kB) == Errc::NotFound);
    CHECK(rig.callError(ItemRequest{ SecretId{} }) == Errc::NotFound);

    CHECK_FALSE(rig.call(UpdateRequest{ id, kUpdateLabel, "renamed", {}, {}, {} }).status);
    CHECK_FALSE(
            rig.call(UpdateRequest{ id, kUpdateAttributes, {}, { { "user", "u" }, { "host", "h" } }, {}, {} }).status);
    CHECK(rig.callError(UpdateRequest{ id, kUpdateAttributes, {}, { { "a", "1" }, { "a", "2" } }, {}, {} })
          == Errc::Malformed);
    CHECK_FALSE(rig.call(UpdateRequest{ id, kUpdateValue, {}, {}, "application/octet-stream", view("v2") }).status);
    CHECK(rig.bqs->seen().empty()); // no consent for writing one's own entry

    const auto item = std::get<ItemReply>(rig.call(ItemRequest{ id }).body).item;
    CHECK(item.label == "renamed");
    REQUIRE(item.attributes.size() == 2);
    CHECK(item.attributes[1].name == "host");
    CHECK(item.contentType == "application/octet-stream");
    CHECK(item.created == stored.created);
    CHECK(item.modified >= stored.modified);

    rig.bqs->answer({ consent(Consent::AllowOnce) });
    const auto got = rig.call(GetRequest{ id });
    REQUIRE_FALSE(got.status);
    CHECK(text(std::get<GetReply>(got.body).value) == "v2");

    // Persisted: one entry, same id, the new value at the last write's record version.
    const vault::Vault v = rig.vault.reopen();
    REQUIRE(v.entries.size() == 1);
    CHECK(v.entries[0].id == id);
    CHECK(v.entries[0].label == "renamed");
    // Writes: store (2), label (3), attributes (4), value (5); the value's record is from the last.
    CHECK(v.epoch == 5);
    CHECK(v.entries[0].recordVersion == 5);
}

TEST_CASE("Ask: another program's question, shown with its requester, answered, nothing kept; no vault needed")
{
    Rig rig(false); // no vault at all: askpass works before enrolment
    Who helper{ "exe:/usr/bin/bsecret-askpass", "/usr/bin/bsecret-askpass" };
    helper.parent = { "/usr/bin/ssh-add", "ssh-add" };
    helper.grandparent = { "", "gpg-agent" };
    rig.bqs->answer({ pin("my passphrase") });
    auto r =
            rig.call(AskRequest{ AskKind::Secret, "T", "Enter passphrase for key:", "P:", "Yes", "No", "rep" }, helper);
    REQUIRE_FALSE(r.status);
    const auto &a = std::get<AskReply>(r.body);
    CHECK(a.yes);
    CHECK(text(a.value) == "my passphrase");
    auto seen = rig.bqs->seen(1);
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].type == kAskPrompt);
    CHECK(seen[0].exe == "/usr/bin/bsecret-askpass");
    CHECK(seen[0].requester == "/usr/bin/ssh-add");
    CHECK(seen[0].requesterName == "ssh-add");
    CHECK(seen[0].starter.empty()); // not identifiable: only its own name
    CHECK(seen[0].starterName == "gpg-agent");
    CHECK(seen[0].reported == "rep");
    CHECK(seen[0].kind == AskKind::Secret);
    CHECK(seen[0].title == "T");
    CHECK(seen[0].description == "Enter passphrase for key:");
    CHECK(seen[0].prompt == "P:");
    CHECK(seen[0].ok == "Yes");
    CHECK(seen[0].cancel == "No");

    rig.bqs->clear();
    rig.bqs->answer({ cancel(), pin(""), pin("bytes for a yes/no") });
    CHECK_FALSE(std::get<AskReply>(rig.call(AskRequest{ AskKind::Secret, {}, "d", {}, {}, {}, {} }, helper).body).yes);
    auto yes = rig.call(AskRequest{ AskKind::Confirm, {}, "Allow use of key?", {}, {}, {}, {} }, helper);
    REQUIRE_FALSE(yes.status);
    CHECK(std::get<AskReply>(yes.body).yes);
    CHECK(std::get<AskReply>(yes.body).value.empty());
    CHECK(rig.callError(AskRequest{ AskKind::Confirm, {}, "d", {}, {}, {}, {} }, helper) == Errc::Malformed);
    CHECK(rig.core->locked()); // nothing about the vault changed
}

TEST_CASE("Ask while the vault is locked asks no unlock; Ask refused by B.QS is an error")
{
    Rig rig; // a vault, locked
    rig.bqs->answer({ pin("x") });
    CHECK(std::get<AskReply>(rig.call(AskRequest{ AskKind::Text, {}, "Username:", {}, {}, {}, {} }).body).yes);
    auto seen = rig.bqs->seen(1);
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].type == kAskPrompt); // no Unlock prompt before it
    CHECK(rig.core->locked());
    rig.bqs->clear();
    // Nothing scripted: the fake B.QS answers Policy, as B.QS does for a prompt it cannot show.
    CHECK(rig.callError(AskRequest{ AskKind::Secret, {}, "d", {}, {}, {}, {} }) == Errc::Policy);
}

TEST_CASE("Hmac and Derive work from the value without releasing it, and ask no consent")
{
    Rig rig;
    rig.unlock();
    const SecretId id = rig.store("hmac key", "key material");
    auto r = rig.call(HmacRequest{ id, view("data") });
    REQUIRE_FALSE(r.status);
    std::array<uint8_t, 32> want;
    crypto::hmacSha256(want, view("key material"), view("data"));
    CHECK(std::get<HmacReply>(r.body).mac == want);

    r = rig.call(DeriveRequest{ id, view("info"), 48 });
    REQUIRE_FALSE(r.status);
    Bytes derived(48);
    crypto::hkdf(derived, view("key material"), {}, view("info"));
    CHECK(Bytes(std::get<DeriveReply>(r.body).key.begin(), std::get<DeriveReply>(r.body).key.end()) == derived);
    CHECK(rig.bqs->seen().empty());
}

TEST_CASE("The core re-checks the broker's peer: owner = exe:<exe>, its own uid, an existing exe")
{
    Rig rig;
    CHECK(rig.callError(StatusRequest{}, { "exe:/usr/bin/a", "/usr/bin/b" }) == Errc::Policy);
    CHECK(rig.callError(StatusRequest{}, { "exe:/usr/bin/a", "/usr/bin/a", geteuid() + 1 }) == Errc::Policy);
    CHECK(rig.callError(StatusRequest{}, { "exe:/usr/bin/a (deleted)", "/usr/bin/a (deleted)" }) == Errc::Policy);
    CHECK(rig.callError(StatusRequest{}, { "exe:a", "a" }) == Errc::Policy);
    CHECK(rig.bqs->seen().empty());
}

TEST_CASE("A malformed client message gets an error reply; a malformed Forward is the broker's fault")
{
    Rig rig;
    static std::vector<uint8_t> fwd(kMaxCoreMessage);
    const Bytes owner = bytesOf(kA.owner);
    const Bytes bad = test::hex("0400 0000 01000000 0102"); // a Get with a 2-byte id
    auto forward = encodeForward(fwd, { 3, { owner, kA.exe, 1, geteuid(), 0 }, bad });
    REQUIRE(forward);
    auto back = rig.core->handleForward(*forward);
    REQUIRE(back);
    auto reply = decodeReply(decodeBack(*back)->message);
    REQUIRE(reply);
    REQUIRE(reply->status);
    CHECK(reply->status->code == Errc::Malformed);
    CHECK_FALSE(rig.core->handleForward(test::hex("0001 0000 03000000")));
}

TEST_CASE("No vault yet: Status lists no custody, everything else is NotFound")
{
    Rig rig(false);
    const auto r = rig.call(StatusRequest{});
    REQUIRE_FALSE(r.status);
    CHECK(std::get<StatusReply>(r.body).custodies.empty());
    CHECK(rig.callError(SearchRequest{}) == Errc::NotFound);
    CHECK(rig.bqs->seen().empty());
}

TEST_CASE("A second core on the same vault directory is Busy")
{
    Rig rig;
    int fds[2];
    REQUIRE(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, fds) == 0);
    Fd other(fds[1]);
    auto prompter = core::Prompter::create(Fd(fds[0]));
    REQUIRE(prompter);
    auto second = core::Core::open(rig.vault.dir, std::move(*prompter), {});
    REQUIRE_FALSE(second);
    CHECK(second.error().code == Errc::Busy);
}

TEST_CASE("B.QS gone: the request fails and the core stays locked")
{
    Rig rig;
    rig.bqs.reset(); // shuts its end down
    const Errc e = rig.callError(SearchRequest{});
    CHECK(e == Errc::System);
    CHECK(rig.core->locked());
}

TEST_CASE("A failed write leaves the vault in memory and on disk as it was")
{
    if (geteuid() == 0) {
        MESSAGE("skipped as root: CAP_DAC_OVERRIDE writes into a read-only directory");
        return;
    }
    Rig rig;
    rig.unlock();
    const SecretId kept = rig.store("kept", "1");
    REQUIRE(chmod(rig.vault.dir.c_str(), 0500) == 0); // the temporary file cannot be created
    const auto r = rig.call(StoreRequest{ false, "login", "lost", {}, "t", view("2") });
    REQUIRE(chmod(rig.vault.dir.c_str(), 0700) == 0);
    REQUIRE(r.status);
    CHECK(r.status->code == Errc::System);
    CHECK(r.status->detail == EACCES);
    const auto items = std::get<SearchReply>(rig.call(SearchRequest{}).body).items;
    REQUIRE(items.size() == 1);
    CHECK(items[0].id == kept);
    CHECK(rig.vault.reopen().entries.size() == 1);
}

TEST_CASE("Enrol creates the vault: B.QS confirms the set, shows the recovery key, takes the new passphrase")
{
    Rig rig(false);
    rig.bqs->answer({ consent(Consent::AllowOnce), consent(Consent::AllowOnce), pin("new passphrase") });
    const auto r = rig.call(EnrolRequest{ { { kCustodyRecovery, 0, {} }, { kCustodyPassphrase, 0, {} } } });
    REQUIRE_FALSE(r.status);
    CHECK_FALSE(rig.core->locked());
    const auto seen = rig.bqs->seen(4);
    REQUIRE(seen.size() == 4);
    CHECK(seen[0].type == kConfirmEnrolPrompt);
    CHECK(seen[0].exe == kA.exe);
    CHECK(seen[0].items == std::vector<uint16_t>{ vault::kTypeRecovery, vault::kTypePassphrase });
    CHECK(seen[1].type == kShowSecretPrompt);
    CHECK(seen[1].custody == vault::kTypeRecovery);
    CHECK(seen[1].text.size() == custody::kRecoveryTextSize); // "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XX"
    CHECK(seen[2].type == kNewSecretPrompt);
    CHECK(seen[2].custody == vault::kTypePassphrase);
    CHECK((seen[3].type == kStateNote && !seen[3].locked));

    // The file: both recipients, in the order asked; the shown key and the typed passphrase open it.
    auto file = vault::readVaultFile(rig.vault.dir);
    REQUIRE(file);
    auto outer = vault::readOuter(*file);
    REQUIRE(outer);
    REQUIRE(outer->recipients.size() == 2);
    auto key = custody::parseRecoveryKey(view(seen[1].text));
    REQUIRE(key);
    auto m1 = custody::recoveryUnwrap(key->span(), outer->recipients[0], outer->header.id);
    auto m2 = custody::passphraseUnwrap(view("new passphrase"), outer->recipients[1], outer->header.id);
    REQUIRE(m1);
    REQUIRE(m2);
    CHECK(crypto::equal(m1->span(), m2->span()));
    CHECK(vault::parsePassphrase(outer->recipients[1])->memKiB == 8); // the cost the core was given

    // Unlocked: storing needs no prompt; after Lock the shown key unlocks it.
    rig.bqs->clear();
    rig.store("first", "1");
    CHECK(rig.bqs->seen().empty());
    CHECK_FALSE(rig.call(LockRequest{}).status);
    rig.bqs->answer({ pin(seen[1].text) });
    CHECK(std::get<SearchReply>(rig.call(SearchRequest{}).body).items.size() == 1);
}

TEST_CASE("Enrol refuses: an existing vault, a duplicate, a custody this machine lacks; any no writes nothing")
{
    {
        Rig rig; // a vault exists
        CHECK(rig.callError(EnrolRequest{ { { kCustodyRecovery, 0, {} } } }) == Errc::Policy);
        CHECK(rig.bqs->seen().empty());
    }
    Rig rig(false);
    auto noVault = [&] { return vault::readVaultFile(rig.vault.dir).error().code == Errc::NotFound; };
    CHECK(rig.callError(EnrolRequest{ { { kCustodyRecovery, 0, {} }, { kCustodyRecovery, 0, {} } } })
          == Errc::Malformed);
    CHECK(rig.callError(EnrolRequest{ { { kCustodyPiv, 0x82, "a" }, { kCustodyPiv, 0x82, "b" } } }) == Errc::Malformed);
    CHECK(rig.callError(EnrolRequest{ { { kCustodyPiv, 0x9A, "signature slot" } } }) == Errc::Malformed);
    CHECK(rig.callError(EnrolRequest{ { { kCustodyPiv, 0x82, "card" } } }) == Errc::Unsupported); // no reader
    CHECK(rig.callError(EnrolRequest{ { { kCustodyTpm, 0, {} } } }) == Errc::Unsupported); // no TPM configured
    CHECK(rig.bqs->seen().empty()); // refused before anything is shown

    const EnrolRequest both{ { { kCustodyRecovery, 0, {} }, { kCustodyPassphrase, 0, {} } } };
    rig.bqs->answer({ consent(Consent::Deny) }); // the set is declined
    CHECK(rig.callError(both) == Errc::Policy);
    rig.bqs->answer({ consent(Consent::AllowOnce), consent(Consent::Deny) }); // the key not written down
    CHECK(rig.callError(both) == Errc::Policy);
    rig.bqs->answer({ consent(Consent::AllowOnce), consent(Consent::AllowOnce), cancel() }); // no passphrase
    CHECK(rig.callError(both) == Errc::Policy);
    CHECK(noVault());
    CHECK(rig.core->locked());
    CHECK(rig.bqs->unanswered() == 0);
}
