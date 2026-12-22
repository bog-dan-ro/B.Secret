// SPDX-License-Identifier: GPL-3.0-or-later
// A bsecret-core in the test process (no broker): the test sends Forwards as the broker would, a fake B.QS
// on a real SOCK_SEQPACKET socketpair answers the prompts from a script. Shared by the core tests.
#pragma once

#include "CoreHarness.hpp"
#include "core/Core.hpp"

#include <deque>
#include <fstream>
#include <memory>
#include <optional>
#include <sstream>
#include <sys/socket.h>
#include <unistd.h>

namespace bsecret::test {

struct Who
{
    std::string owner, exe;
    uint32_t uid = geteuid();
    Ancestor parent{}, grandparent{}; // as the broker found them (views into static strings)
    uint64_t inode = 0; // the pidfd inode the broker found
    identity::Clean sso = identity::Clean::NotChecked; // the broker's single sign-on check
};
const Who kA{ "exe:/usr/bin/a", "/usr/bin/a" };
const Who kB{ "exe:/usr/bin/b", "/usr/bin/b" };
// The bsecret-manager every Rig's core answers the manager operations for (docs/manager.md).
inline constexpr std::string_view kManagerExe = "/usr/bin/bsecret-manager";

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

// A core on a VaultDir, with a fake B.QS on its prompt channel; call() is the broker.
struct Rig
{
    VaultDir vault;
    std::unique_ptr<FakeBqs> bqs;
    std::unique_ptr<core::Core> core; // destroyed first: closing its end ends the fake B.QS
    std::deque<Bytes> kept; // replies are views: keep every one alive for the test

    // card: the custodies' card (a FakeCard); with one the vault gets no PIV-shaped recipient, which the card
    // would be asked to open. tpm: the custodies' TCTI (a swtpm's), none by default.
    explicit Rig(bool create = true, piv::ApduTransport *card = nullptr, std::optional<std::string> tpm = std::nullopt)
        : vault(create, {}, card == nullptr)
    {
        int fds[2];
        REQUIRE(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, fds) == 0);
        bqs = std::make_unique<FakeBqs>(Fd(fds[1]));
        auto prompter = core::Prompter::create(Fd(fds[0]));
        REQUIRE(prompter);
        // The cheapest Argon2id for a passphrase made at enrolment: the blade runs these tests too.
        auto c = core::Core::open(vault.dir, std::move(*prompter), { card, std::move(tpm), { 1, 8 } },
                                  std::string(kManagerExe));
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
        auto forward = encodeForward(
                fwd,
                { 9, { owner, who.exe, 1234, who.uid, 0, who.parent, who.grandparent, who.inode, who.sso }, *message });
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

} // namespace bsecret::test
