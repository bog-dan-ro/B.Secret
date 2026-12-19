// SPDX-License-Identifier: GPL-3.0-or-later
// bsecret-askpass and pinentry-bsecret against the real core and broker (tests/ServiceHarness.hpp), with a
// fake B.QS answering the Ask prompts: the requester and its starter come from the kernel, the answers go
// back, nothing is stored. ssh-keygen plays a real requester (skipped without it). No display is set, and
// SSH_ASKPASS_REQUIRE=force makes OpenSSH use the askpass anyway: nothing opens a window anywhere.
#include "ServiceHarness.hpp"

using namespace bsecret;
using namespace bsecret::proto;
using namespace bsecret::test;

namespace {

std::string askpass()
{
    const char *env = std::getenv("BSECRET_TEST_ASKPASS");
    return std::filesystem::canonical(env ? env : BSECRET_TEST_ASKPASS);
}
std::string pinentryExe()
{
    const char *env = std::getenv("BSECRET_TEST_PINENTRY");
    return std::filesystem::canonical(env ? env : BSECRET_TEST_PINENTRY);
}
const bool kNoSshKeygen = std::string_view(BSECRET_TEST_SSH_KEYGEN).empty()
        || std::string_view(BSECRET_TEST_SSH_KEYGEN).ends_with("-NOTFOUND");

std::string comm()
{
    std::ifstream in("/proc/self/comm");
    std::string name;
    std::getline(in, name);
    return name;
}

std::string parentExe()
{
    char path[48], link[PATH_MAX] = {};
    std::snprintf(path, sizeof path, "/proc/%d/exe", static_cast<int>(getppid()));
    return readlink(path, link, sizeof link - 1) > 0 ? std::string(link) : std::string();
}

} // namespace

TEST_CASE("bsecret-askpass: the question goes to B.QS with this test as the requester; the answer comes back")
{
    Service s(false); // no vault needed
    const std::string runtime = "XDG_RUNTIME_DIR=" + s.root + "/run";
    s.bqs->answer({ pin("my passphrase") });
    Run r = runProgram(askpass(), { "Enter passphrase for /k: " }, { runtime });
    CHECK(r.status == 0);
    CHECK(r.out == "my passphrase\n");
    auto seen = s.bqs->seen(1);
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].type == kAskPrompt);
    CHECK(seen[0].exe == askpass());
    CHECK(seen[0].requester == selfExe());
    CHECK(seen[0].requesterName == comm());
    CHECK(seen[0].starter == parentExe());
    CHECK(seen[0].kind == AskKind::Secret);
    CHECK(seen[0].description == "Enter passphrase for /k: ");

    s.bqs->clear();
    s.bqs->answer({ cancel(), pin(""), pin("bogdan") });
    r = runProgram(askpass(), { "Enter passphrase:" }, { runtime });
    CHECK(r.status == 1);
    CHECK(r.out.empty());
    r = runProgram(askpass(), { "Allow use of key? Key fingerprint SHA256:x." },
                   { runtime, "SSH_ASKPASS_PROMPT=confirm" });
    CHECK(r.status == 0);
    CHECK(r.out.empty());
    r = runProgram(askpass(), { "Username for 'https://example.com': " }, { runtime });
    CHECK(r.out == "bogdan\n");
    seen = s.bqs->seen(3);
    REQUIRE(seen.size() == 3);
    CHECK(seen[1].kind == AskKind::Confirm);
    CHECK(seen[2].kind == AskKind::Text);

    CHECK(runProgram(askpass(), { "a", "b" }, { runtime }).status == 2);
    CHECK(runProgram(askpass(), { "x" }, { "XDG_RUNTIME_DIR=" + s.root + "/nowhere" }).status == 1);
}

TEST_CASE("ssh-keygen asks through bsecret-askpass: requester ssh-keygen, started by this test"
          * doctest::skip(kNoSshKeygen))
{
    Service s(false);
    const std::string runtime = "XDG_RUNTIME_DIR=" + s.root + "/run";
    const std::string key = s.root + "/key";
    REQUIRE(runProgram(BSECRET_TEST_SSH_KEYGEN, { "-q", "-t", "ecdsa", "-b", "384", "-N", "pw-for-key", "-f", key }, {})
                    .status
            == 0);
    s.bqs->answer({ pin("pw-for-key") });
    Run r = runProgram(BSECRET_TEST_SSH_KEYGEN, { "-y", "-f", key },
                       { runtime, "SSH_ASKPASS=" + askpass(), "SSH_ASKPASS_REQUIRE=force" });
    CHECK(r.status == 0);
    CHECK(r.out.starts_with("ecdsa-sha2-nistp384 "));
    auto seen = s.bqs->seen(1);
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].requester == std::filesystem::canonical(BSECRET_TEST_SSH_KEYGEN));
    CHECK(seen[0].requesterName == "ssh-keygen");
    CHECK(seen[0].starter == selfExe());
    CHECK(seen[0].description.find(key) != std::string::npos);
}

TEST_CASE("pinentry-bsecret: an Assuan conversation from this test; the requester's report is passed on")
{
    Service s(false);
    const std::string runtime = "XDG_RUNTIME_DIR=" + s.root + "/run";
    s.bqs->answer({ pin("gpg pass") });
    Run r = runProgram(pinentryExe(), {}, { runtime },
                       "OPTION owner=4242/1000 host\nSETDESC Unlock the key%0Aplease\nSETPROMPT Passphrase:\n"
                       "GETPIN\nBYE\n");
    CHECK(r.status == 0);
    CHECK(r.out == "OK Pleased to meet you\nOK\nOK\nOK\nD gpg pass\nOK\nOK closing connection\n");
    auto seen = s.bqs->seen(1);
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].exe == pinentryExe());
    CHECK(seen[0].requester == selfExe());
    CHECK(seen[0].reported == "process 4242 (uid 1000) on host");
    CHECK(seen[0].description == "Unlock the key\nplease");
    CHECK(seen[0].prompt == "Passphrase:");

    // No B.Secret: GETPIN fails with a general error instead of hanging.
    r = runProgram(pinentryExe(), {}, { "XDG_RUNTIME_DIR=" + s.root + "/nowhere" }, "GETPIN\nBYE\n");
    CHECK(r.out == "OK Pleased to meet you\nERR 83886081 General error <Pinentry>\nOK closing connection\n");
}
