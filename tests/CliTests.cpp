// SPDX-License-Identifier: GPL-3.0-or-later
// bsecret, the CLI, against the real service (tests/ServiceHarness.hpp), and the phase-4 acceptance:
// two different programs cannot read each other's secrets. Program B is a copy of bsecret at another
// path: the owner id is the executable's path, so it is a different program to B.Secret.
// BSECRET_TEST_CLI overrides the CLI's path (runs outside the build tree).
#include "ServiceHarness.hpp"

#include <fcntl.h>

using namespace bsecret;
using namespace bsecret::proto;
using namespace bsecret::test;

namespace {

std::string cliPath()
{
    const char *env = std::getenv("BSECRET_TEST_CLI");
    return std::filesystem::canonical(env ? env : BSECRET_TEST_CLI);
}

struct Run
{
    int status = -1;
    std::string out, err;
};

std::string drain(int fd)
{
    std::string s;
    char buf[4096];
    for (ssize_t n; (n = read(fd, buf, sizeof buf)) > 0;)
        s.append(buf, static_cast<size_t>(n));
    ::close(fd);
    return s;
}

// Runs exe with args in the service's session; input on stdin.
Run cli(const Service &s, const std::string &exe, std::vector<std::string> args, std::string_view input = {})
{
    int in[2], out[2], err[2];
    REQUIRE(pipe2(in, O_CLOEXEC) == 0);
    REQUIRE(pipe2(out, O_CLOEXEC) == 0);
    REQUIRE(pipe2(err, O_CLOEXEC) == 0);
    std::string runtime = "XDG_RUNTIME_DIR=" + s.root + "/run";
    char *envp[] = { runtime.data(), nullptr };
    std::vector<char *> argv{ const_cast<char *>(exe.c_str()) };
    for (std::string &a : args)
        argv.push_back(a.data());
    argv.push_back(nullptr);
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, in[0], 0);
    posix_spawn_file_actions_adddup2(&actions, out[1], 1);
    posix_spawn_file_actions_adddup2(&actions, err[1], 2);
    pid_t pid = -1;
    const int rc = posix_spawn(&pid, exe.c_str(), &actions, nullptr, argv.data(), envp);
    posix_spawn_file_actions_destroy(&actions);
    ::close(in[0]);
    ::close(out[1]);
    ::close(err[1]);
    REQUIRE(rc == 0);
    if (!input.empty())
        REQUIRE(write(in[1], input.data(), input.size()) == static_cast<ssize_t>(input.size()));
    ::close(in[1]);
    Run r;
    r.out = drain(out[0]);
    r.err = drain(err[0]);
    r.status = exitStatus(pid);
    return r;
}

std::string hexString(ByteView b)
{
    std::string s;
    for (uint8_t v : b) {
        s.push_back("0123456789abcdef"[v >> 4]);
        s.push_back("0123456789abcdef"[v & 15]);
    }
    return s;
}

std::string idOf(const Run &r)
{
    REQUIRE(r.status == 0);
    REQUIRE(r.out.size() == 33); // 32 hex digits and a newline
    return r.out.substr(0, 32);
}

} // namespace

TEST_CASE("bsecret enrol creates the vault through B.QS; bsecret status reports it")
{
    Service s(false);
    const std::string a = cliPath();
    Run r = cli(s, a, { "status" });
    CHECK(r.status == 0);
    CHECK(r.out == "locked\ncustodies: none (no vault yet: bsecret enrol)\n");

    s.bqs->answer({ consent(Consent::AllowOnce), consent(Consent::AllowOnce), pin("a passphrase") });
    r = cli(s, a, { "enrol", "--recovery", "--passphrase" });
    CHECK(r.status == 0);
    CHECK(r.err.empty());
    const auto seen = s.bqs->seen(4);
    REQUIRE(seen.size() == 4);
    CHECK(seen[0].type == kConfirmEnrolPrompt);
    CHECK(seen[0].exe == a);
    CHECK(seen[0].items == std::vector<uint16_t>{ kCustodyRecovery, kCustodyPassphrase });
    CHECK(seen[1].type == kShowSecretPrompt);
    CHECK(seen[2].type == kNewSecretPrompt);

    r = cli(s, a, { "status" });
    CHECK(r.out == "unlocked\ncustodies: recovery passphrase\n");
    r = cli(s, a, { "enrol", "--recovery" });
    CHECK(r.status == 1); // a vault exists
    CHECK(r.err == "bsecret: refused by policy\n");
}

TEST_CASE("Acceptance: two different programs cannot read each other's secrets")
{
    Service s;
    const std::string a = cliPath();
    const std::string b = s.root + "/other/bsecret";
    std::filesystem::create_directories(s.root + "/other");
    std::filesystem::copy_file(a, b);

    s.bqs->answer({ pin(s.vault->recoveryText) });
    const std::string idA = idOf(cli(s, a, { "store", "token", "service=x" }, "a-token"));
    const std::string idB = idOf(cli(s, b, { "store", "token", "service=x" }, "b-token"));
    CHECK(idA != idB);

    // B sees nothing of A's, and A nothing of B's: not in a search, not by id, no prompt shown.
    s.bqs->clear();
    Run r = cli(s, b, { "search" });
    CHECK(r.status == 0);
    CHECK(r.out == idB + "\tdefault\ttoken\tservice=x\n");
    r = cli(s, a, { "search", "service=x" });
    CHECK(r.out == idA + "\tdefault\ttoken\tservice=x\n");
    for (const char *op : { "get", "delete", "hmac" }) {
        r = cli(s, b, { op, idA });
        CHECK(r.status == 1);
        CHECK(r.err == "bsecret: not found\n");
        r = cli(s, a, { op, idB });
        CHECK(r.status == 1);
    }
    CHECK(s.bqs->seen().empty());

    // Each gets its own value, after a consent prompt that names the program asking.
    s.bqs->answer({ consent(Consent::AllowOnce), consent(Consent::AllowOnce) });
    r = cli(s, a, { "get", idA });
    CHECK(r.status == 0);
    CHECK(r.out == "a-token");
    r = cli(s, b, { "get", idB });
    CHECK(r.out == "b-token");
    const auto seen = s.bqs->seen(2);
    REQUIRE(seen.size() == 2);
    CHECK(seen[0].exe == a);
    CHECK(seen[1].exe == b);

    // A refused release prints nothing.
    s.bqs->answer({ consent(Consent::Deny) });
    r = cli(s, a, { "get", idA });
    CHECK(r.status == 1);
    CHECK(r.out.empty());
    CHECK(r.err == "bsecret: refused by policy\n");
}

TEST_CASE("bsecret: values byte-exact; replace, delete, hmac, derive, lock; bad input")
{
    Service s;
    const std::string a = cliPath();
    s.bqs->answer({ pin(s.vault->recoveryText) });
    const std::string binary("line\nwith\0nul\n", 14);
    const std::string id =
            idOf(cli(s, a, { "store", "--collection", "keys", "--type", "application/octet-stream", "blob" }, binary));
    s.bqs->answer({ consent(Consent::AllowUntilLock) });
    Run r = cli(s, a, { "get", id });
    CHECK(r.out == binary);
    r = cli(s, a, { "search", "--collection", "keys" });
    CHECK(r.out == id + "\tkeys\tblob\t\n");

    r = cli(s, a, { "hmac", id }, "data");
    std::array<uint8_t, 32> mac;
    crypto::hmacSha256(mac, view(binary), view("data"));
    CHECK(r.out == hexString(mac) + "\n");
    r = cli(s, a, { "derive", id, "16", "info" });
    Bytes key(16);
    crypto::hkdf(key, view(binary), {}, view("info"));
    CHECK(r.out == hexString(key) + "\n");

    const std::string replaced = idOf(cli(s, a, { "store", "--replace", "--collection", "keys", "blob" }, "v2"));
    CHECK(cli(s, a, { "search", "--collection", "keys" }).out == replaced + "\tkeys\tblob\t\n");
    CHECK(cli(s, a, { "delete", replaced }).status == 0);
    CHECK(cli(s, a, { "search" }).out.empty());

    CHECK(cli(s, a, { "lock" }).status == 0);
    CHECK(cli(s, a, { "status" }).out.starts_with("locked\n"));

    CHECK(cli(s, a, { "store", "big" }, std::string(kMaxValue + 1, 'x')).err == "bsecret: too large\n");
    for (const std::vector<std::string> &bad : { std::vector<std::string>{ "frob" },
                                                 { "get", "nothex" },
                                                 { "store" },
                                                 { "derive", id, "65" },
                                                 { "enrol" },
                                                 { "store", "--bogus", "x" } })
        CHECK(cli(s, a, bad).status == 2);
}
