// SPDX-License-Identifier: GPL-3.0-or-later
// bsecret-core: started by B.QS with the prompt channel as fd 3 (decision 6). Opens the vault directory
// ($XDG_DATA_HOME/bsecret), spawns bsecretd from its own directory with fd 3 = the core channel and an
// environment cut down to what the broker needs, confines itself (Confine.hpp), then answers the
// broker's Forwards one at a time. Ends when B.QS closes the prompt channel or the broker exits.
#include "Confine.hpp"
#include "Core.hpp"
#include "base/Audit.hpp"
#include "crypto/Crypto.hpp"
#include "custody/piv/PcscTransport.hpp"

#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <string>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

extern char **environ;

using namespace bsecret;

namespace {

constexpr int kPromptFd = 3;

int fatal(const char *what, const Error &e)
{
    std::fprintf(stderr, "bsecret-core: %s: %s (%ld)\n", what, errorText(e.code), e.detail);
    return 1;
}

bool seqpacket(int fd)
{
    int type = 0;
    socklen_t len = sizeof type;
    return getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) == 0 && type == SOCK_SEQPACKET;
}

std::string vaultDir()
{
    if (const char *data = std::getenv("XDG_DATA_HOME"); data && data[0] == '/')
        return std::string(data) + "/bsecret";
    if (const char *home = std::getenv("HOME"); home && home[0] == '/')
        return std::string(home) + "/.local/share/bsecret";
    return {};
}

// The broker's environment: what it needs and nothing else (no LD_*, no inherited junk).
std::vector<std::string> brokerEnvironment()
{
    static constexpr const char *kKeep[] = {
        "HOME=", "XDG_RUNTIME_DIR=", "XDG_DATA_HOME=",    "XDG_STATE_HOME=", "DBUS_SESSION_BUS_ADDRESS=", "LANG=",
        "LC_",   "BSECRET_AUDIT=",   "BSECRET_SSH_AGENT="
    };
    std::vector<std::string> env;
    for (char **e = environ; *e; ++e) {
        for (const char *keep : kKeep) {
            if (std::strncmp(*e, keep, std::strlen(keep)) == 0) {
                env.emplace_back(*e);
                break;
            }
        }
    }
    return env;
}

// bsecretd next to this executable, with fd 3 = channel.
Result<pid_t> spawnBroker(int channel)
{
    std::string self(PATH_MAX, '\0');
    const ssize_t n = readlink("/proc/self/exe", self.data(), self.size());
    if (n <= 0 || static_cast<size_t>(n) == self.size())
        return fail(Errc::System, errno);
    self.resize(static_cast<size_t>(n));
    const std::string path = self.substr(0, self.rfind('/') + 1) + "bsecretd";

    std::vector<std::string> env = brokerEnvironment();
    std::vector<char *> envp;
    for (std::string &e : env)
        envp.push_back(e.data());
    envp.push_back(nullptr);
    std::string arg0 = "bsecretd";
    char *argv[] = { arg0.data(), nullptr };

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, channel, 3); // replaces the prompt channel: never inherited
    pid_t pid = -1;
    const int rc = posix_spawn(&pid, path.c_str(), &actions, nullptr, argv, envp.data());
    posix_spawn_file_actions_destroy(&actions);
    if (rc != 0)
        return fail(Errc::System, rc);
    return pid;
}

// Forwards in, Backs out, until the prompt channel or the broker goes away.
int serve(core::Core &core, int broker, int brokerPidfd)
{
    auto rx = secureArena().allocate(proto::kMaxCoreMessage); // a Forward can carry a value to store
    if (!rx)
        return fatal("receive buffer", rx.error());
    pollfd fds[] = { { broker, POLLIN, 0 }, { kPromptFd, 0, 0 }, { brokerPidfd, POLLIN, 0 } };
    for (;;) {
        // Opened by the card: look at it before each request and every second while waiting (lock on removal).
        const int ready = poll(fds, 3, core.watchingCard() ? core::Core::kCardCheckMs : -1);
        const int error = errno;
        core.checkCard();
        if (ready < 0) {
            if (error == EINTR)
                continue;
            return 1;
        }
        if (fds[1].revents & (POLLHUP | POLLERR))
            return 0; // B.QS closed the prompt channel: the session is over
        if (fds[2].revents)
            return 1; // the broker exited
        if (!(fds[0].revents & POLLIN)) {
            if (fds[0].revents)
                return 1;
            continue;
        }
        iovec iov{ rx->data(), rx->size() };
        msghdr msg{};
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        const ssize_t n = recvmsg(broker, &msg, MSG_CMSG_CLOEXEC);
        if (n <= 0)
            return 1;
        if (msg.msg_flags & MSG_TRUNC) {
            audit::event("refused", { { "reason", "oversized-forward" } });
            continue;
        }
        const auto back = core.handleForward(ByteView(rx->data(), static_cast<size_t>(n)));
        wipe(rx->span().first(static_cast<size_t>(n)));
        if (!back) {
            audit::event("refused", { { "reason", "malformed-forward" } });
            continue;
        }
        const bool sent = send(broker, back->data(), back->size(), MSG_NOSIGNAL) == static_cast<ssize_t>(back->size());
        core.wipeOutput();
        if (!sent)
            return 1;
    }
}

std::string joined(const std::vector<std::string> &words)
{
    std::string out;
    for (const std::string &w : words)
        out += (out.empty() ? "" : ",") + w;
    return out.empty() ? "-" : out;
}

} // namespace

int main()
{
    secureArena(); // fail closed: a core that cannot lock memory does not run
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    if (!seqpacket(kPromptFd)) {
        std::fputs("bsecret-core: fd 3 must be the prompt channel; B.QS starts this program\n", stderr);
        return 2;
    }
    fcntl(kPromptFd, F_SETFD, FD_CLOEXEC);
    if (chdir("/") != 0) // no inherited working directory
        return fatal("chdir", { Errc::System, errno });
    setenv("TSS2_LOG", "all+none", 1); // a planted vault cannot fill the log through the TSS
    if (!crypto::init()) {
        std::fputs("bsecret-core: libsodium or libcrypto cannot be initialised\n", stderr);
        return 1;
    }
    audit::open("bsecret-core");
    const std::string dir = vaultDir();
    if (dir.empty()) {
        std::fputs("bsecret-core: neither XDG_DATA_HOME nor HOME is set\n", stderr);
        return 2;
    }

    auto prompter = core::Prompter::create(Fd(kPromptFd));
    if (!prompter)
        return fatal("prompt channel", prompter.error());
    static piv::PcscTransport card; // connects only when a PIV recipient is being opened
    core::Custodies custodies{ &card, std::nullopt, {} }; // E3: the format's Argon2id default
#ifdef BSECRET_HAVE_TPM
    // The TSS default TCTI, used only for a TPM recipient; only on a machine that has a TPM, so that Status tells the
    // manager the truth and a TPM custody is refused where there is none (the blade has no TPM).
    if (access("/dev/tpmrm0", F_OK) == 0 || access("/dev/tpm0", F_OK) == 0)
        custodies.tpm = std::string();
#endif
    // The manager operations answer only this executable (docs/manager.md); none when built without the manager.
    auto core = core::Core::open(dir, std::move(*prompter), custodies, BSECRET_MANAGER_PATH);
    if (!core)
        return fatal(core.error().code == Errc::Busy ? "another bsecret-core holds the vault" : "vault directory",
                     core.error());

    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0)
        return fatal("socketpair", { Errc::System, errno });
    Fd brokerFd(pair[0]);
    auto pid = spawnBroker(pair[1]);
    ::close(pair[1]);
    if (!pid)
        return fatal("spawning bsecretd", pid.error());
    const Fd pidfd(static_cast<int>(syscall(SYS_pidfd_open, *pid, 0)));

    // After the broker's spawn (it must not be exec'd inside our user namespace), before the first request.
    core::Policy policy;
    policy.vaultDir = dir;
#ifdef BSECRET_HAVE_TPM
    policy.tpm = true;
#endif
    auto confined = core::confine(policy);
    if (!confined) {
        audit::event("start",
                     { { "result", audit::errorName(confined.error().code) },
                       { "detail", std::to_string(confined.error().detail) } });
        brokerFd.reset();
        waitpid(*pid, nullptr, 0);
        return fatal("confinement", confined.error());
    }
    audit::event("start", { { "applied", joined(confined->applied) }, { "missing", joined(confined->missing) } });

    const int status = pidfd ? serve(**core, brokerFd.get(), pidfd.get()) : 1;
    brokerFd.reset(); // the broker sees its channel close and exits
    waitpid(*pid, nullptr, 0);
    return status;
}
