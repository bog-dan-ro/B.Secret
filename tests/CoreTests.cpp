// SPDX-License-Identifier: GPL-3.0-or-later
// bsecret-core's request handling end to end, without a broker: the test sends Forwards as the broker
// would, and a fake B.QS on a real SOCK_SEQPACKET socketpair answers the prompts from a script. The
// vault has a PIV recipient (skipped: no card reader here), a recovery key and a passphrase.
#include "TestUtil.hpp"
#include "core/Core.hpp"
#include "custody/Passphrase.hpp"
#include "custody/Recovery.hpp"
#include "vault/VaultFile.hpp"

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
using bsecret::test::secure;
using namespace std::chrono_literals;

namespace {

constexpr std::string_view kPassphrase = "correct horse";

crypto::Key key(const SecureBuffer &b)
{
    return b.span().first<crypto::kKeySize>();
}

Bytes bytesOf(std::string_view s)
{
    return { s.begin(), s.end() };
}

// What the fake B.QS saw, and what it is told to answer.
struct Seen
{
    uint16_t type = 0;
    uint16_t custody = 0;
    int tries = 0;
    std::string exe, label;
    bool locked = false;
};
struct Scripted
{
    bool cancel = false;
    std::string pin;
    std::optional<Consent> consent;
};
Scripted pin(std::string_view p)
{
    return { false, std::string(p), std::nullopt };
}
Scripted cancel()
{
    return { true, {}, std::nullopt };
}
Scripted consent(Consent c)
{
    return { false, {}, c };
}

class FakeBqs
{
public:
    explicit FakeBqs(Fd fd) : m_fd(std::move(fd)), m_thread([this] { loop(); }) { }
    FakeBqs(const FakeBqs &) = delete;
    FakeBqs &operator=(const FakeBqs &) = delete;
    ~FakeBqs()
    {
        shutdown(m_fd.get(), SHUT_RDWR);
        m_thread.join();
    }

    void answer(std::initializer_list<Scripted> answers)
    {
        std::lock_guard lock(m_mutex);
        m_script.insert(m_script.end(), answers);
    }
    // The prompts and notes seen so far, waiting up to a second for at least n.
    std::vector<Seen> seen(size_t n = 0)
    {
        for (int i = 0; i < 100; ++i) {
            {
                std::lock_guard lock(m_mutex);
                if (m_seen.size() >= n)
                    return m_seen;
            }
            std::this_thread::sleep_for(10ms);
        }
        std::lock_guard lock(m_mutex);
        return m_seen;
    }
    size_t unanswered()
    {
        std::lock_guard lock(m_mutex);
        return m_script.size();
    }
    void clear()
    {
        std::lock_guard lock(m_mutex);
        m_seen.clear();
    }

private:
    void loop()
    {
        std::vector<uint8_t> in(kMaxMessage), out(kMaxMessage);
        for (;;) {
            const ssize_t n = recv(m_fd.get(), in.data(), in.size(), 0);
            if (n <= 0)
                return;
            auto prompt = decodePrompt(ByteView(in.data(), static_cast<size_t>(n)));
            if (!prompt)
                return;
            Seen s;
            s.type = prompt->header.type;
            std::visit(
                    [&](const auto &p) {
                        using T = std::decay_t<decltype(p)>;
                        if constexpr (std::is_same_v<T, UnlockPrompt>) {
                            s.custody = p.custody;
                            s.tries = p.tries;
                            s.label = p.label;
                        } else if constexpr (std::is_same_v<T, ConsentPrompt>) {
                            s.exe = p.exe;
                            s.label = p.label;
                        } else {
                            s.locked = p.locked;
                        }
                    },
                    prompt->prompt);
            std::optional<Scripted> next;
            {
                std::lock_guard lock(m_mutex);
                m_seen.push_back(s);
                if (s.type != kStateNote && !m_script.empty()) {
                    next = m_script.front();
                    m_script.pop_front();
                }
            }
            if (s.type == kStateNote)
                continue;
            Result<ByteView> reply = fail(Errc::Policy);
            if (!next) // nothing scripted: refuse, so an unexpected prompt cannot hang the test
                reply = encodeAnswerError(out, s.type, prompt->header.id, { Errc::Policy });
            else if (s.type == kConsentPrompt)
                reply = encodeAnswer(out, prompt->header.id, next->consent.value_or(Consent::Deny));
            else
                reply = encodeAnswer(out, prompt->header.id, UnlockAnswer{ next->cancel, view(next->pin) });
            if (!reply || send(m_fd.get(), reply->data(), reply->size(), MSG_NOSIGNAL) < 0)
                return;
        }
    }

    Fd m_fd;
    std::mutex m_mutex;
    std::deque<Scripted> m_script;
    std::vector<Seen> m_seen;
    std::thread m_thread;
};

// A vault directory with a PIV-shaped recipient, a recovery key and a passphrase (cheapest Argon2id).
struct VaultDir
{
    std::string dir;
    SecureBuffer master = secure(vault::kMasterSize, 0x4d);
    SecureBuffer recoveryKey = secure(custody::kRecoveryKeySize, 0x52);
    std::string recoveryText;

    explicit VaultDir(bool create = true)
    {
        char tmpl[] = "/tmp/bsecret-core-XXXXXX";
        REQUIRE(mkdtemp(tmpl));
        dir = tmpl;
        auto text = custody::formatRecoveryKey(recoveryKey.span());
        REQUIRE(text);
        recoveryText = std::string(bsecret::text(text->span()));
        if (!create)
            return;
        vault::Vault v = vault::newVault();
        const Bytes g = test::hex("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
                                  "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");
        const SecureBuffer kek = secure(crypto::kKeySize, 0x99);
        v.recipients.push_back(vault::wrapMaster(vault::kTypePivP256,
                                                 vault::pivPrefix({ 0x82, vault::kAlgP256, g, g, view("card") }), v.id,
                                                 key(kek), key(master)));
        auto recovery = custody::recoveryRecipient(recoveryKey.span(), v.id, key(master));
        auto passphrase = custody::passphraseRecipient(view(kPassphrase), { 1, 8 }, v.id, key(master));
        REQUIRE(recovery);
        REQUIRE(passphrase);
        v.recipients.push_back(std::move(*recovery));
        v.recipients.push_back(std::move(*passphrase));
        auto bytes = vault::writeVault(v, key(master));
        REQUIRE(bytes);
        REQUIRE(vault::writeVaultFile(dir, *bytes));
    }
    VaultDir(const VaultDir &) = delete;
    VaultDir &operator=(const VaultDir &) = delete;
    ~VaultDir()
    {
        std::error_code ignored;
        std::filesystem::remove_all(dir, ignored);
    }

    vault::Vault reopen() const
    {
        auto file = vault::readVaultFile(dir);
        REQUIRE(file);
        auto v = vault::openVault(*file, key(master));
        REQUIRE(v);
        return std::move(*v);
    }
};

struct Who
{
    std::string owner, exe;
    uint32_t uid = geteuid();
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
        auto c = core::Core::open(vault.dir, std::move(*prompter), {});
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
        auto forward = encodeForward(fwd, { 9, { owner, who.exe, 1234, who.uid, 0 }, *message });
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
    CHECK(s.custodies == std::vector<uint16_t>{ vault::kTypePivP256, vault::kTypeRecovery, vault::kTypePassphrase });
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
