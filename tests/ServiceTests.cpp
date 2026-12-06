// SPDX-License-Identifier: GPL-3.0-or-later
// The real programs: this test starts bsecret-core as B.QS would (fd 3 = the prompt channel, with the
// fake B.QS on the other end, in a temporary HOME and XDG directories); the core spawns bsecretd, and
// the test talks to the native socket as a client: its owner id is this test executable.
// The vault has only software custodies (recovery key, passphrase): no test here may open the host's
// smartcard or TPM. BSECRET_TEST_CORE overrides the core's path (runs outside the build tree).
#include "CoreHarness.hpp"
#include "proto/Native.hpp"

#include <climits>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>

using namespace bsecret;
using namespace bsecret::proto;
using namespace bsecret::test;

namespace {

std::string corePath()
{
    const char *env = std::getenv("BSECRET_TEST_CORE");
    return env ? env : BSECRET_TEST_CORE;
}

std::string selfExe()
{
    std::string exe(PATH_MAX, '\0');
    const ssize_t n = readlink("/proc/self/exe", exe.data(), exe.size());
    REQUIRE(n > 0);
    exe.resize(static_cast<size_t>(n));
    return exe;
}

bool waitFor(const std::function<bool()> &condition)
{
    for (int i = 0; i < 300; ++i) {
        if (condition())
            return true;
        std::this_thread::sleep_for(10ms);
    }
    return condition();
}

// Starts bsecret-core in root's HOME and XDG directories with promptFd as its fd 3.
pid_t startCore(const std::string &root, int promptFd)
{
    std::vector<std::string> env = { "HOME=" + root, "XDG_RUNTIME_DIR=" + root + "/run",
                                     "XDG_DATA_HOME=" + root + "/data" };
    std::vector<char *> envp;
    for (std::string &e : env)
        envp.push_back(e.data());
    envp.push_back(nullptr);
    std::string path = corePath();
    char *argv[] = { path.data(), nullptr };
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, promptFd, 3);
    pid_t pid = -1;
    const int rc = posix_spawn(&pid, path.c_str(), &actions, nullptr, argv, envp.data());
    posix_spawn_file_actions_destroy(&actions);
    REQUIRE(rc == 0);
    return pid;
}

int exitStatus(pid_t pid)
{
    int status = 0;
    REQUIRE(waitpid(pid, &status, 0) == pid);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

struct Service
{
    std::string root;
    std::unique_ptr<VaultDir> vault;
    std::unique_ptr<FakeBqs> bqs;
    pid_t core = -1;
    std::deque<Bytes> kept;

    Service()
    {
        char tmpl[] = "/tmp/bsecret-svc-XXXXXX";
        REQUIRE(mkdtemp(tmpl));
        root = tmpl;
        REQUIRE(mkdir((root + "/run").c_str(), 0700) == 0);
        vault = std::make_unique<VaultDir>(true, root + "/data/bsecret", false);
        int fds[2];
        REQUIRE(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, fds) == 0);
        bqs = std::make_unique<FakeBqs>(Fd(fds[1]));
        core = startCore(root, fds[0]);
        ::close(fds[0]);
        REQUIRE(waitFor([&] { return access(socketPath().c_str(), F_OK) == 0; }));
    }
    Service(const Service &) = delete;
    Service &operator=(const Service &) = delete;
    ~Service()
    {
        stop();
        std::error_code ignored;
        std::filesystem::remove_all(root, ignored);
    }

    std::string socketPath() const { return root + "/run/bsecret/socket"; }

    // B.QS closes the prompt channel: the core ends, its broker after it. The core's exit status.
    int stop()
    {
        bqs.reset();
        if (core < 0)
            return -1;
        const int status = exitStatus(core);
        core = -1;
        return status;
    }

    Fd connect() const
    {
        Fd fd(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0));
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        socketPath().copy(addr.sun_path, sizeof addr.sun_path - 1);
        REQUIRE(::connect(fd.get(), reinterpret_cast<const sockaddr *>(&addr), sizeof addr) == 0);
        return fd;
    }

    void send(const Fd &fd, const Request &request, uint32_t id = 1)
    {
        std::vector<uint8_t> buf(kMaxMessage);
        auto message = encodeRequest(buf, id, request);
        REQUIRE(message);
        REQUIRE(::send(fd.get(), message->data(), message->size(), MSG_NOSIGNAL)
                == static_cast<ssize_t>(message->size()));
    }
    // The next reply on fd; nullopt if the broker closed the connection.
    std::optional<DecodedReply> receive(const Fd &fd)
    {
        Bytes &in = kept.emplace_back(kMaxMessage);
        const ssize_t n = recv(fd.get(), in.data(), in.size(), 0);
        if (n <= 0)
            return std::nullopt;
        in.resize(static_cast<size_t>(n));
        auto reply = decodeReply(in);
        REQUIRE(reply);
        return *reply;
    }
    DecodedReply call(const Fd &fd, const Request &request)
    {
        send(fd, request);
        auto reply = receive(fd);
        REQUIRE(reply);
        return *reply;
    }
};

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
        const std::string task = "/proc/" + std::to_string(s.core) + "/task/" + std::to_string(s.core);
        REQUIRE(stat(("/proc/" + std::to_string(s.core) + "/environ").c_str(), &st) == 0);
        CHECK(st.st_uid == 0);
        std::ifstream children(task + "/children");
        pid_t broker = 0;
        children >> broker;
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
    CHECK(status.custodies == std::vector<uint16_t>{ vault::kTypeRecovery, vault::kTypePassphrase });
    CHECK(s.bqs->seen().empty());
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
