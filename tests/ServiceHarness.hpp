// SPDX-License-Identifier: GPL-3.0-or-later
// The real bsecret-core (BSECRET_TEST_CORE, or the build tree's) started as B.QS would start it: fd 3 =
// the prompt channel with a fake B.QS on the other end, in a temporary HOME and XDG directories. The
// core spawns bsecretd; tests talk to its socket. The vault has only software custodies: nothing here
// may open the host's smartcard or TPM.
#pragma once

#include "CoreHarness.hpp"
#include "proto/Native.hpp"

#include <climits>
#include <cstdlib>
#include <fcntl.h>
#include <fstream>
#include <functional>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>

namespace bsecret::test {

inline std::string corePath()
{
    const char *env = std::getenv("BSECRET_TEST_CORE");
    return env ? env : BSECRET_TEST_CORE;
}

inline std::string selfExe()
{
    std::string exe(PATH_MAX, '\0');
    const ssize_t n = readlink("/proc/self/exe", exe.data(), exe.size());
    REQUIRE(n > 0);
    exe.resize(static_cast<size_t>(n));
    return exe;
}

inline bool waitFor(const std::function<bool()> &condition)
{
    for (int i = 0; i < 300; ++i) {
        if (condition())
            return true;
        std::this_thread::sleep_for(10ms);
    }
    return condition();
}

// Starts bsecret-core in root's HOME and XDG directories with promptFd as its fd 3, its audit lines on
// stderr (not the user's journal); extra: more of its environment (e.g. DBUS_SESSION_BUS_ADDRESS:
// without it the broker serves no Secret Service).
inline pid_t startCore(const std::string &root, int promptFd, const std::vector<std::string> &extra = {})
{
    std::vector<std::string> env = { "HOME=" + root, "XDG_RUNTIME_DIR=" + root + "/run",
                                     "XDG_DATA_HOME=" + root + "/data", "BSECRET_AUDIT=stderr" };
    env.insert(env.end(), extra.begin(), extra.end());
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

inline int exitStatus(pid_t pid)
{
    int status = 0;
    REQUIRE(waitpid(pid, &status, 0) == pid);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

struct Run
{
    int status = -1;
    std::string out, err;
};

inline std::string drain(int fd)
{
    std::string s;
    char buf[4096];
    for (ssize_t n; (n = read(fd, buf, sizeof buf)) > 0;)
        s.append(buf, static_cast<size_t>(n));
    ::close(fd);
    return s;
}

// Runs exe with args and exactly env as its environment; input on stdin.
inline Run runProgram(const std::string &exe, std::vector<std::string> args, std::vector<std::string> env,
                      std::string_view input = {})
{
    int in[2], out[2], err[2];
    REQUIRE(pipe2(in, O_CLOEXEC) == 0);
    REQUIRE(pipe2(out, O_CLOEXEC) == 0);
    REQUIRE(pipe2(err, O_CLOEXEC) == 0);
    std::vector<char *> envp;
    for (std::string &e : env)
        envp.push_back(e.data());
    envp.push_back(nullptr);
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
    const int rc = posix_spawn(&pid, exe.c_str(), &actions, nullptr, argv.data(), envp.data());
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

struct Service
{
    std::string root;
    std::unique_ptr<VaultDir> vault;
    std::unique_ptr<FakeBqs> bqs;
    pid_t core = -1;
    std::deque<Bytes> kept;

    // withVault: a vault with a recovery key and a passphrase (no card, no TPM); false: none yet (enrol).
    explicit Service(bool withVault = true, const std::vector<std::string> &env = {})
    {
        char tmpl[] = "/tmp/bsecret-svc-XXXXXX";
        REQUIRE(mkdtemp(tmpl));
        root = tmpl;
        REQUIRE(mkdir((root + "/run").c_str(), 0700) == 0);
        vault = std::make_unique<VaultDir>(withVault, root + "/data/bsecret", false);
        int fds[2];
        REQUIRE(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, fds) == 0);
        bqs = std::make_unique<FakeBqs>(Fd(fds[1]));
        core = startCore(root, fds[0], env);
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

} // namespace bsecret::test
