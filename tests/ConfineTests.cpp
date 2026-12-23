// SPDX-License-Identifier: GPL-3.0-or-later
// bsecret-core's confinement (src/core/Confine.hpp), one case per restriction: a forked child applies
// the core's own confine() to a policy for a temporary directory and then tries the operation; what is
// forbidden must fail, what the core needs must still work. Last, the broker's flags must keep the
// /proc reads that identify its clients (docs/hardening.md). Nothing here opens a card or a TPM.
#include "base/Fd.hpp"
#include "base/Process.hpp"
#include "core/Confine.hpp"

#include <doctest/doctest.h>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <dlfcn.h>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <glob.h>
#include <linux/capability.h>
#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <sched.h>
#include <stdlib.h>
#include <string>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace bsecret;

namespace {

constexpr int kConfineFailed = 255;

int landlockAbi()
{
    return static_cast<int>(syscall(444, nullptr, 0, 1));
}

int result(bool ok)
{
    return ok ? 0 : errno;
}

sockaddr_un unixAddress(const std::string &path)
{
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    REQUIRE(path.size() < sizeof addr.sun_path);
    path.copy(addr.sun_path, sizeof addr.sun_path - 1);
    return addr;
}

Fd listenAt(const std::string &path)
{
    Fd fd(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    const sockaddr_un addr = unixAddress(path);
    REQUIRE(bind(fd.get(), reinterpret_cast<const sockaddr *>(&addr), sizeof addr) == 0);
    REQUIRE(listen(fd.get(), 4) == 0);
    return fd;
}

// 0 if a connect to path works, else its errno; path "@name" is an abstract socket.
int connectTo(const std::string &path)
{
    const Fd fd(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    sockaddr_un addr = unixAddress(path);
    if (path[0] == '@')
        addr.sun_path[0] = '\0';
    const auto len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path.size());
    return result(connect(fd.get(), reinterpret_cast<const sockaddr *>(&addr), len) == 0);
}

// A temporary directory with the vault directory, a stand-in pcscd socket, a socket and a file outside
// the rules, and an abstract socket.
struct Root
{
    std::string dir;
    std::string abstract = "@bsecret-test-" + std::to_string(getpid());
    Fd pcscd, other, abstractFd;

    Root()
    {
        char tmpl[] = "/tmp/bsecret-confine-XXXXXX";
        REQUIRE(mkdtemp(tmpl));
        dir = tmpl;
        for (const char *sub : { "/vault", "/pcscd", "/other" })
            REQUIRE(mkdir((dir + sub).c_str(), 0700) == 0);
        std::ofstream(dir + "/other/file") << "outside";
        std::ofstream(dir + "/vault/vault") << "vault";
        pcscd = listenAt(dir + "/pcscd/pcscd.comm");
        other = listenAt(dir + "/other/socket");
        abstractFd = Fd(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
        sockaddr_un addr = unixAddress(abstract);
        addr.sun_path[0] = '\0';
        const auto len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + abstract.size());
        REQUIRE(bind(abstractFd.get(), reinterpret_cast<const sockaddr *>(&addr), len) == 0);
        REQUIRE(listen(abstractFd.get(), 4) == 0);
    }
    Root(const Root &) = delete;
    Root &operator=(const Root &) = delete;
    ~Root()
    {
        std::error_code ignored;
        std::filesystem::remove_all(dir, ignored);
    }

    core::Policy policy() const
    {
        core::Policy p;
        p.vaultDir = dir + "/vault";
        p.pcscd = dir + "/pcscd";
        return p;
    }
};

// fn's result (an errno, 0 = it worked) in a child that confined itself with policy first;
// kConfineFailed if confine() failed, 1000 + the signal if the child was killed.
int confined(const core::Policy &policy, const std::function<int(const core::Confinement &)> &fn)
{
    const pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        const auto c = core::confine(policy);
        _exit(c ? fn(*c) : kConfineFailed);
    }
    int status = 0;
    REQUIRE(waitpid(pid, &status, 0) == pid);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1000 + WTERMSIG(status);
}

int confined(const core::Policy &policy, const std::function<int()> &fn)
{
    return confined(policy, [&](const core::Confinement &) { return fn(); });
}

bool contains(const std::vector<std::string> &words, const std::string &word)
{
    return std::ranges::find(words, word) != words.end();
}

// Whether confine() installs its seccomp filter here: x86_64, and sparc64 kernels with filter mode.
bool filtered(const core::Policy &policy)
{
    return confined(policy, [](const core::Confinement &c) { return contains(c.applied, "seccomp") ? 0 : 1; }) == 0;
}

int inetSocket(int type, int protocol, uint16_t port)
{
    const Fd fd(socket(AF_INET, type | SOCK_CLOEXEC, protocol));
    if (!fd)
        return errno;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (type == SOCK_STREAM)
        return result(connect(fd.get(), reinterpret_cast<const sockaddr *>(&addr), sizeof addr) == 0);
    icmphdr echo{};
    echo.type = ICMP_ECHO;
    return result(sendto(fd.get(), &echo, sizeof echo, 0, reinterpret_cast<const sockaddr *>(&addr), sizeof addr) > 0);
}

// A library this test has not loaded, as the core loads pcsclite's real library or a TCTI late.
std::string lateLibrary()
{
    for (const char *pattern : { "/usr/lib/*/libpcsclite_real.so.1", "/usr/lib*/libpcsclite_real.so.1",
                                 "/usr/lib/*/libtss2-tcti-device.so.0" }) {
        glob_t g{};
        std::string found;
        if (glob(pattern, 0, nullptr, &g) == 0 && g.gl_pathc > 0)
            found = g.gl_pathv[0];
        globfree(&g);
        if (!found.empty())
            return found;
    }
    return {};
}

} // namespace

TEST_CASE("The core's confinement applies every measure this machine has")
{
    const Root r;
    CHECK(confined(r.policy(),
                   [](const core::Confinement &c) {
                       const bool landlocked = std::ranges::any_of(
                               c.applied, [](const std::string &w) { return w.starts_with("landlock:"); });
                       return contains(c.applied, "userns") && contains(c.applied, "nnp") && landlocked ? 0 : 1;
                   })
          == 0);
#if defined(__x86_64__)
    CHECK(filtered(r.policy()));
#elif defined(__sparc__)
    // Filter mode needs a kernel with the sparc64 port: applied, or reported missing.
    CHECK(confined(r.policy(),
                   [](const core::Confinement &c) {
                       return contains(c.applied, "seccomp") != contains(c.missing, "seccomp") ? 0 : 1;
                   })
          == 0);
#endif
#if !defined(__sparc__)
    CHECK(confined(r.policy(), [](const core::Confinement &c) { return contains(c.applied, "mdwe") ? 0 : 1; }) == 0);
#endif
}

TEST_CASE("A rule path that does not exist is reported, not fatal")
{
    const Root r;
    core::Policy p = r.policy();
    p.pcscd = r.dir + "/no-pcscd";
    CHECK(confined(p, [&](const core::Confinement &c) { return contains(c.missing, p.pcscd) ? 0 : 1; }) == 0);
}

TEST_CASE("Confined, the core opens no file outside its rules and runs no program")
{
    const Root r;
    CHECK(confined(r.policy(), [&] { return result(open((r.dir + "/other/file").c_str(), O_RDONLY) >= 0); }) == EACCES);
    CHECK(confined(r.policy(), [] { return result(open("/etc/passwd", O_RDONLY) >= 0); }) == EACCES);
    CHECK(confined(r.policy(),
                   [&] { return result(open((r.dir + "/other/new").c_str(), O_CREAT | O_WRONLY, 0600) >= 0); })
          == EACCES);
    CHECK(confined(r.policy(),
                   [] {
                       execl("/bin/true", "true", nullptr);
                       return errno;
                   })
          == EACCES);
}

TEST_CASE("Confined, the core still reads and replaces its vault and loads a library late")
{
    const Root r;
    const std::string vault = r.dir + "/vault";
    CHECK(confined(r.policy(),
                   [&] {
                       char buf[8];
                       const Fd in(open((vault + "/vault").c_str(), O_RDONLY | O_NOFOLLOW));
                       if (!in || read(in.get(), buf, sizeof buf) != 5)
                           return 1;
                       std::string tmp = vault + "/vault.tmp-XXXXXX";
                       const Fd out(mkostemp(tmp.data(), O_CLOEXEC));
                       if (!out || write(out.get(), "new", 3) != 3 || fsync(out.get()) != 0)
                           return 2;
                       if (rename(tmp.c_str(), (vault + "/vault").c_str()) != 0)
                           return 3;
                       const Fd dirFd(open(vault.c_str(), O_RDONLY | O_DIRECTORY));
                       if (!dirFd || fsync(dirFd.get()) != 0)
                           return 4;
                       std::string failed = vault + "/vault.tmp-XXXXXX"; // a temp that is unlinked again
                       const Fd gone(mkostemp(failed.data(), O_CLOEXEC));
                       return gone && unlink(failed.c_str()) == 0 ? 0 : 5;
                   })
          == 0);
    std::ifstream written(vault + "/vault");
    std::string content;
    written >> content;
    CHECK(content == "new");

    const std::string library = lateLibrary();
    if (library.empty()) {
        MESSAGE("no pcsclite or TCTI library installed: late dlopen not tested");
        return;
    }
    CHECK(confined(r.policy(), [&] { return dlopen(library.c_str(), RTLD_NOW) ? 0 : 1; }) == 0);
}

TEST_CASE("Confined, the core reaches pcscd's socket and no other pathname or abstract socket")
{
    const Root r;
    CHECK(confined(r.policy(), [&] { return connectTo(r.dir + "/pcscd/pcscd.comm"); }) == 0);
    if (landlockAbi() >= 9)
        CHECK(confined(r.policy(), [&] { return connectTo(r.dir + "/other/socket"); }) == EACCES);
    // An abstract name lives in a network namespace (ECONNREFUSED in the core's); Landlock's scope
    // refuses it too (EPERM).
    const int abstract = confined(r.policy(), [&] { return connectTo(r.abstract); });
    CHECK((abstract == ECONNREFUSED || abstract == EPERM));
}

TEST_CASE("Confined, the core has no network: no TCP, no UDP, no ICMP")
{
    // The seccomp filter refuses the socket (x86_64), else the network namespace has only a down
    // loopback, else Landlock refuses TCP and UDP; ICMP needs the namespace (or the filter).
    const auto refused = [](int e) { return e == EAFNOSUPPORT || e == ENETUNREACH || e == EACCES; };
    const Root r;
    const int tcp = confined(r.policy(), [] { return inetSocket(SOCK_STREAM, 0, 9); });
    const int udp = confined(r.policy(), [] { return inetSocket(SOCK_DGRAM, 0, 9); });
    const int icmp = confined(r.policy(), [] { return inetSocket(SOCK_DGRAM, IPPROTO_ICMP, 0); });
    CHECK(refused(tcp));
    CHECK(refused(udp));
    CHECK(refused(icmp));
}

TEST_CASE("Confined, the core can neither signal nor trace another process")
{
    const Root r;
    if (landlockAbi() >= 6)
        CHECK(confined(r.policy(), [] { return result(kill(getppid(), 0) == 0); }) == EPERM);
    CHECK(confined(r.policy(), [] { return result(ptrace(PTRACE_SEIZE, getppid(), nullptr, nullptr) == 0); }) == EPERM);
}

TEST_CASE("Confined, the core creates no namespace")
{
    const Root r;
    if (!filtered(r.policy()) && landlockAbi() < 12) {
        MESSAGE("neither the seccomp filter nor Landlock ABI 12 here: nested namespaces not refused");
        return;
    }
    CHECK(confined(r.policy(), [] { return result(unshare(CLONE_NEWUSER) == 0); }) == EPERM);
}

TEST_CASE("Confined, the core holds no capability, not even in its own user namespace")
{
    const Root r;
    CHECK(confined(r.policy(),
                   [](const core::Confinement &c) {
                       __user_cap_header_struct header{ _LINUX_CAPABILITY_VERSION_3, 0 };
                       __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3]{};
                       if (!contains(c.applied, "userns") || syscall(SYS_capget, &header, data) != 0)
                           return 1;
                       for (const auto &d : data) {
                           if (d.effective || d.permitted || d.inheritable)
                               return 2;
                       }
                       return 0;
                   })
          == 0);
}

#if !defined(__sparc__)
TEST_CASE("Confined, the core cannot make writable memory executable (MDWE)")
{
    const Root r;
    CHECK(confined(r.policy(),
                   [] {
                       void *page = mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                       if (page == MAP_FAILED)
                           return 1;
                       return result(mprotect(page, 4096, PROT_READ | PROT_EXEC) == 0);
                   })
          == EACCES);
}
#endif

#if defined(__x86_64__) || (defined(__sparc__) && defined(__arch64__))
TEST_CASE("Confined, the core opens no socket but AF_UNIX and has no io_uring (seccomp)")
{
    const Root r;
    if (!filtered(r.policy())) {
        MESSAGE("no seccomp filter mode in this kernel");
        return;
    }
    CHECK(confined(r.policy(), [] { return result(Fd(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)).get() >= 0); })
          == 0);
    CHECK(confined(r.policy(), [] { return result(socket(AF_INET6, SOCK_STREAM, 0) >= 0); }) == EAFNOSUPPORT);
    CHECK(confined(r.policy(), [] { return result(socket(AF_NETLINK, SOCK_RAW, 0) >= 0); }) == EAFNOSUPPORT);
    CHECK(confined(r.policy(), [] { return result(syscall(__NR_io_uring_setup, 1, nullptr) >= 0); }) == ENOSYS);
}

TEST_CASE("Confined, the core cannot clone into a namespace, join one or use clone3, but can fork (seccomp)")
{
    const Root r;
    if (!filtered(r.policy())) {
        MESSAGE("no seccomp filter mode in this kernel");
        return;
    }
    // If clone were let through, parent and child would both return 99.
    CHECK(confined(r.policy(),
                   [] {
                       const long pid = syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, 0, 0, 0, 0);
                       return pid == -1 ? errno : 99;
                   })
          == EPERM);
    CHECK(confined(r.policy(), [] { return result(setns(0, CLONE_NEWNET) == 0); }) == EPERM);
    CHECK(confined(r.policy(), [] { return result(syscall(__NR_clone3, nullptr, 0) >= 0); }) == ENOSYS);
    CHECK(confined(r.policy(),
                   [] {
                       const pid_t pid = fork();
                       if (pid == 0)
                           _exit(0);
                       int status = 0;
                       return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) ? WEXITSTATUS(status) : 1;
                   })
          == 0);
}
#endif

#if defined(__sparc__) && defined(__arch64__)
TEST_CASE("Confined, the core cannot open a socket through socketcall, but binds and listens (seccomp, sparc64)")
{
    const Root r;
    if (!filtered(r.policy())) {
        MESSAGE("no seccomp filter mode in this kernel");
        return;
    }
    CHECK(confined(r.policy(),
                   [] {
                       unsigned long args[] = { AF_UNIX, SOCK_STREAM, 0 };
                       return result(syscall(__NR_socketcall, 1 /* SYS_SOCKET */, args) >= 0);
                   })
          == ENOSYS);
    // glibc's bind and listen go through socketcall.
    CHECK(confined(r.policy(),
                   [] {
                       const Fd fd(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
                       const sa_family_t autobind = AF_UNIX;
                       return result(
                               fd && bind(fd.get(), reinterpret_cast<const sockaddr *>(&autobind), sizeof autobind) == 0
                               && listen(fd.get(), 1) == 0);
                   })
          == 0);
}

TEST_CASE("Confined, the core is killed by a 32-bit syscall (seccomp, sparc64)")
{
    const Root r;
    if (!filtered(r.policy())) {
        MESSAGE("no seccomp filter mode in this kernel");
        return;
    }
    // getpid through the 32-bit syscall trap, which any task may use.
    CHECK(confined(r.policy(),
                   [] {
                       register long g1 asm("g1") = __NR_getpid;
                       register long o0 asm("o0") = 0;
                       asm volatile("ta 0x10" : "+r"(o0) : "r"(g1) : "cc", "memory");
                       return 0;
                   })
          == 1000 + SIGSYS);
}
#endif

TEST_CASE("The broker's flags keep the /proc reads that identify a client: exe, maps, status")
{
    int ready[2];
    REQUIRE(pipe(ready) == 0);
    const pid_t client = fork();
    REQUIRE(client >= 0);
    if (client == 0) {
        ::close(ready[0]);
        if (write(ready[1], "x", 1) != 1)
            _exit(1);
        pause();
        _exit(0);
    }
    ::close(ready[1]);
    char x = 0;
    REQUIRE(read(ready[0], &x, 1) == 1);
    ::close(ready[0]);

    const pid_t reader = fork();
    REQUIRE(reader >= 0);
    if (reader == 0) { // the broker's flags, then its reads of a sibling
        if (!setNoNewPrivs() || !refuseExecGain() || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0)
            _exit(kConfineFailed);
        const std::string proc = "/proc/" + std::to_string(client);
        char buf[4096];
        if (readlink((proc + "/exe").c_str(), buf, sizeof buf) <= 0)
            _exit(1);
        for (const char *file : { "/maps", "/status" }) {
            const Fd fd(open((proc + file).c_str(), O_RDONLY));
            if (!fd || read(fd.get(), buf, sizeof buf) <= 0)
                _exit(2);
        }
        _exit(0);
    }
    int status = 0;
    REQUIRE(waitpid(reader, &status, 0) == reader);
    kill(client, SIGKILL);
    waitpid(client, nullptr, 0);
    REQUIRE(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
}
