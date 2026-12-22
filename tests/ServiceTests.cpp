// SPDX-License-Identifier: GPL-3.0-or-later
// The real programs: this test starts bsecret-core as B.QS would (fd 3 = the prompt channel, with the
// fake B.QS on the other end, in a temporary HOME and XDG directories); the core spawns bsecretd, and
// the test talks to the native socket as a client: its owner id is this test executable.
// The vault has only software custodies (recovery key, passphrase): no test here may open the host's
// smartcard or TPM. BSECRET_TEST_CORE overrides the core's path (runs outside the build tree).
#include "ServiceHarness.hpp"
#include "base/Audit.hpp"

#include <sstream>

using namespace bsecret;
using namespace bsecret::proto;
using namespace bsecret::test;

namespace {

// The child of parent, from /proc/<pid>/stat (readable even for a non-dumpable process): the
// task/<tid>/children file needs CONFIG_PROC_CHILDREN, which the blade's kernel does not have.
pid_t childOf(pid_t parent)
{
    for (const auto &entry : std::filesystem::directory_iterator("/proc")) {
        const std::string name = entry.path().filename();
        if (name.find_first_not_of("0123456789") != std::string::npos)
            continue;
        std::ifstream in(entry.path() / "stat");
        std::string line;
        std::getline(in, line);
        const size_t close = line.rfind(')'); // the command name may hold spaces and parentheses
        if (close == std::string::npos)
            continue;
        std::istringstream fields(line.substr(close + 1));
        std::string state;
        pid_t ppid = 0;
        if (fields >> state >> ppid && ppid == parent)
            return static_cast<pid_t>(std::stoi(name));
    }
    return 0;
}

// A field of /proc/<pid>/status (readable for a non-dumpable process too), "" if absent.
std::string statusField(pid_t pid, const std::string &key)
{
    std::ifstream in("/proc/" + std::to_string(pid) + "/status");
    for (std::string line; std::getline(in, line);) {
        if (line.starts_with(key + ":")) {
            const size_t value = line.find_first_not_of(" \t", key.size() + 1);
            return value == std::string::npos ? std::string() : line.substr(value);
        }
    }
    return {};
}

} // namespace

TEST_CASE("bsecret-core starts bsecretd: socket in a 0700 directory, Status answers through both")
{
    Service s;
    struct stat st;
    REQUIRE(stat((s.root + "/run/bsecret").c_str(), &st) == 0);
    CHECK((st.st_mode & 07777) == 0700);
    REQUIRE(lstat(s.socketPath().c_str(), &st) == 0);
    CHECK(S_ISSOCK(st.st_mode));
    CHECK((st.st_mode & 0777) == 0600);

    // Both processes are non-dumpable (PR_SET_DUMPABLE 0): their /proc files belong to root, so no
    // process of the user, this test included, can read their memory or environment.
    if (geteuid() != 0) {
        REQUIRE(stat(("/proc/" + std::to_string(s.core) + "/environ").c_str(), &st) == 0);
        CHECK(st.st_uid == 0);
        const pid_t broker = childOf(s.core);
        REQUIRE(broker > 0);
        REQUIRE(stat(("/proc/" + std::to_string(broker) + "/environ").c_str(), &st) == 0);
        CHECK(st.st_uid == 0);
        std::ifstream comm("/proc/" + std::to_string(broker) + "/comm");
        std::string name;
        comm >> name;
        CHECK(name == "bsecretd");
    }

    const Fd c = s.connect();
    const auto r = s.call(c, StatusRequest{});
    REQUIRE_FALSE(r.status);
    const auto &status = std::get<StatusReply>(r.body);
    CHECK(status.locked);
    REQUIRE(status.custodies.size() == 2);
    CHECK(status.custodies[0].type == vault::kTypeRecovery);
    CHECK(status.custodies[1].type == vault::kTypePassphrase);
    CHECK(s.bqs->seen().empty());
}

TEST_CASE("The running core is confined (no_new_privs, no capabilities, seccomp); the broker has no_new_privs")
{
    Service s;
    REQUIRE(waitFor([&] { return statusField(s.core, "NoNewPrivs") == "1"; }));
    CHECK(statusField(s.core, "CapEff") == "0000000000000000");
    CHECK(statusField(s.core, "CapPrm") == "0000000000000000");
#if defined(__x86_64__)
    CHECK(statusField(s.core, "Seccomp") == "2");
#endif
    const pid_t broker = childOf(s.core);
    REQUIRE(broker > 0);
    REQUIRE(waitFor([&] { return statusField(broker, "NoNewPrivs") == "1"; }));
    CHECK(statusField(broker, "Seccomp") == "0");
    // The core is in its own user namespace, the broker is not (it must read its clients' /proc). The
    // namespaces of a non-dumpable process are visible to root only.
    if (geteuid() == 0) {
        struct stat own, core, brokerNs;
        REQUIRE(stat("/proc/self/ns/user", &own) == 0);
        REQUIRE(stat(("/proc/" + std::to_string(s.core) + "/ns/user").c_str(), &core) == 0);
        REQUIRE(stat(("/proc/" + std::to_string(broker) + "/ns/user").c_str(), &brokerNs) == 0);
        CHECK(core.st_ino != own.st_ino);
        CHECK(brokerNs.st_ino == own.st_ino);
    }
}

TEST_CASE("A client stores and gets: unlock and consent through B.QS; the owner is the client's executable")
{
    Service s;
    const Fd c = s.connect();
    s.bqs->answer({ pin(s.vault->recoveryText) });
    auto r = s.call(c,
                    StoreRequest{ false, "login", "ssh key", { { "service", "ssh" } }, "text/plain", view("hunter2") });
    REQUIRE_FALSE(r.status);
    const SecretId id = std::get<StoreReply>(r.body).id;

    s.bqs->answer({ consent(Consent::AllowOnce) });
    r = s.call(c, GetRequest{ id });
    REQUIRE_FALSE(r.status);
    CHECK(text(std::get<GetReply>(r.body).value) == "hunter2");
    const auto seen = s.bqs->seen(3);
    REQUIRE(seen.size() == 3);
    CHECK(seen[0].type == kUnlockPrompt);
    CHECK(seen[1].type == kStateNote);
    CHECK(seen[2].type == kConsentPrompt);
    CHECK(seen[2].exe == selfExe());
    CHECK(seen[2].label == "ssh key");

    // In the file under the owner id the broker read from the kernel.
    CHECK(s.stop() == 0);
    const vault::Vault v = s.vault->reopen();
    REQUIRE(v.entries.size() == 1);
    CHECK(text(v.entries[0].owner) == "exe:" + selfExe());
}

TEST_CASE("The audit lines name the program, the id and the decision; never a value, label or attribute")
{
    // The core inherits this test's stderr, where BSECRET_AUDIT=stderr sends its lines: a file for now.
    char path[] = "/tmp/bsecret-audit-XXXXXX";
    const Fd log(mkstemp(path));
    REQUIRE(log);
    unlink(path);
    const Fd saved(dup(2));
    REQUIRE(dup2(log.get(), 2) == 2);
    std::string id;
    std::string recovery;
    {
        Service s;
        recovery = s.vault->recoveryText;
        const Fd c = s.connect();
        s.bqs->answer({ pin(s.vault->recoveryText) });
        auto r = s.call(c,
                        StoreRequest{ false,
                                      "audit-collection",
                                      "audit-label",
                                      { { "audit-name", "audit-attr" } },
                                      "text/plain",
                                      view("audit-s3cret") });
        REQUIRE_FALSE(r.status);
        const SecretId stored = std::get<StoreReply>(r.body).id;
        id = audit::hex(stored);
        s.bqs->answer({ consent(Consent::Deny) });
        CHECK(s.call(c, GetRequest{ stored }).status);
        s.bqs->answer({ consent(Consent::AllowOnce) });
        CHECK_FALSE(s.call(c, GetRequest{ stored }).status);
        CHECK(s.stop() == 0);
    }
    REQUIRE(dup2(saved.get(), 2) == 2);
    REQUIRE(lseek(log.get(), 0, SEEK_SET) == 0);
    std::string lines;
    char buf[4096];
    for (ssize_t n; (n = read(log.get(), buf, sizeof buf)) > 0;)
        lines.append(buf, static_cast<size_t>(n));
    const std::string exe = selfExe();
    CHECK(lines.find("bsecret-core: audit: start applied=") != std::string::npos);
    CHECK(lines.find("bsecretd: audit: start applied=nnp") != std::string::npos);
    CHECK(lines.find("bsecret-core: audit: unlock custody=recovery result=ok") != std::string::npos);
    CHECK(lines.find("bsecret-core: audit: store exe=" + exe + " id=" + id + " result=ok") != std::string::npos);
    CHECK(lines.find("bsecret-core: audit: get exe=" + exe + " id=" + id + " decision=denied result=policy")
          != std::string::npos);
    CHECK(lines.find("bsecret-core: audit: get exe=" + exe + " id=" + id + " decision=once result=ok")
          != std::string::npos);
    for (const char *never : { "audit-s3cret", "audit-label", "audit-name", "audit-attr", "audit-collection" })
        CHECK(lines.find(never) == std::string::npos);
    CHECK(lines.find(recovery) == std::string::npos);
}

TEST_CASE("Replies go to the connection that asked")
{
    Service s;
    const Fd a = s.connect(), b = s.connect();
    s.send(a, StatusRequest{}, 11);
    s.send(b, StatusRequest{}, 22);
    const auto rb = s.receive(b), ra = s.receive(a);
    REQUIRE(ra);
    REQUIRE(rb);
    CHECK(ra->header.id == 11);
    CHECK(rb->header.id == 22);
}

TEST_CASE("The broker answers a malformed request itself and drops a client that sends too much")
{
    Service s;
    const Fd c = s.connect();
    const Bytes bad = hex("0400 0000 07000000 0102"); // a Get with a 2-byte id
    REQUIRE(send(c.get(), bad.data(), bad.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(bad.size()));
    const auto r = s.receive(c);
    REQUIRE(r);
    CHECK(r->header.id == 7);
    REQUIRE(r->status);
    CHECK(r->status->code == Errc::Malformed);

    const Fd big = s.connect();
    const Bytes huge(kMaxMessage + 1, 0);
    REQUIRE(send(big.get(), huge.data(), huge.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(huge.size()));
    CHECK_FALSE(s.receive(big)); // closed
    CHECK_FALSE(s.call(c, StatusRequest{}).status); // the others are still served
}

TEST_CASE("A second core for the same vault exits; the first keeps serving")
{
    Service s;
    int fds[2];
    REQUIRE(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, fds) == 0);
    const Fd other(fds[1]);
    const pid_t second = startCore(s.root, fds[0]);
    ::close(fds[0]);
    CHECK(exitStatus(second) == 1);
    const Fd c = s.connect();
    CHECK_FALSE(s.call(c, StatusRequest{}).status);
}

TEST_CASE("Closing the prompt channel ends the core and the broker; the socket goes away")
{
    Service s;
    const Fd c = s.connect();
    CHECK(s.stop() == 0);
    CHECK(waitFor([&] { return access(s.socketPath().c_str(), F_OK) != 0; }));
    CHECK_FALSE(s.receive(c)); // the broker closed the connection
}

TEST_CASE("Single sign-on on the native socket: the broker checks each Get; this test is no system program")
{
    char path[] = "/tmp/bsecret-audit-XXXXXX";
    const Fd log(mkstemp(path));
    REQUIRE(log);
    unlink(path);
    const Fd saved(dup(2));
    REQUIRE(dup2(log.get(), 2) == 2);
    std::string id;
    {
        Service s;
        // Before the core first opens the vault: SSO on, and this test's entry marked "always".
        vault::Vault v = s.vault->reopen();
        v.sso = true;
        vault::Entry e;
        e.owner = bytesOf("exe:" + selfExe());
        e.label = "marked";
        e.policy = vault::kPolicyAlways;
        auto stored = vault::putSecret(v, key(s.vault->master), std::move(e), view("v"));
        REQUIRE(stored);
        id = audit::hex(*stored);
        auto bytes = vault::writeVault(v, key(s.vault->master));
        REQUIRE(bytes);
        REQUIRE(vault::writeVaultFile(s.vault->dir, *bytes));

        const Fd c = s.connect();
        s.bqs->answer({ pin(s.vault->recoveryText), consent(Consent::AllowOnce) });
        auto r = s.call(c, GetRequest{ *stored });
        REQUIRE_FALSE(r.status);
        const auto seen = s.bqs->seen(3);
        REQUIRE_FALSE(seen.empty());
        CHECK(seen.back().type == kConsentPrompt); // no Launch query: the broker's check failed first
        CHECK_FALSE(seen.back().always);
        for (const Seen &x : seen)
            CHECK(x.type != kLaunchQuery);
        CHECK(s.stop() == 0);
    }
    REQUIRE(dup2(saved.get(), 2) == 2);
    REQUIRE(lseek(log.get(), 0, SEEK_SET) == 0);
    std::string lines;
    char buf[4096];
    for (ssize_t n; (n = read(log.get(), buf, sizeof buf)) > 0;)
        lines.append(buf, static_cast<size_t>(n));
    INFO(lines);
    // This test's binary lives where its user (or root) can write: "mapping", whatever Yama says.
    CHECK(lines.find("bsecret-core: audit: get exe=" + selfExe() + " id=" + id + " decision=once sso=mapping result=ok")
          != std::string::npos);
}
