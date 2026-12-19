// SPDX-License-Identifier: GPL-3.0-or-later
// Peer identity over a real pathname AF_UNIX socket: forked and exec'd peers, exited peers, deleted
// and over-long executable paths. The exec'd peer is bsecret-peer-helper (BSECRET_TEST_PEER
// overrides its path, for runs outside the build tree).
#include "identity/Identity.hpp"

#include <doctest/doctest.h>

#include <cerrno>
#include <climits>
#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <poll.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/pidfd.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace bsecret;
using namespace bsecret::identity;
namespace fs = std::filesystem;

namespace {

std::string helperPath()
{
    const char *env = std::getenv("BSECRET_TEST_PEER");
    return env ? env : BSECRET_TEST_PEER;
}

std::string selfExe()
{
    std::string exe(PATH_MAX, '\0');
    const ssize_t n = readlink("/proc/self/exe", exe.data(), exe.size());
    REQUIRE(n > 0);
    exe.resize(static_cast<size_t>(n));
    return exe;
}

std::string text(const Bytes &b)
{
    return { b.begin(), b.end() };
}

// A listening socket in a fresh directory, and the peer process that connects to it.
struct Rig
{
    std::string dir;
    std::string path;
    Fd listener;
    Fd conn;
    pid_t child = -1;

    Rig()
    {
        char tmpl[] = "/tmp/bsecret-id-XXXXXX";
        REQUIRE(mkdtemp(tmpl));
        dir = tmpl;
        path = dir + "/sock";
        listener = Fd(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        path.copy(addr.sun_path, sizeof addr.sun_path - 1);
        REQUIRE(bind(listener.get(), reinterpret_cast<const sockaddr *>(&addr), sizeof addr) == 0);
        REQUIRE(listen(listener.get(), 1) == 0);
    }
    Rig(const Rig &) = delete;
    Rig &operator=(const Rig &) = delete;
    ~Rig()
    {
        conn.reset();
        if (child > 0)
            waitpid(child, nullptr, 0);
        std::error_code ignored;
        fs::remove_all(dir, ignored);
    }

    // Starts the peer: exe empty = a forked copy of this test, else exec exe. Returns once the peer has
    // connected and written its byte.
    void start(const std::string &exe = {})
    {
        child = fork();
        REQUIRE(child >= 0);
        if (child == 0) {
            if (!exe.empty()) {
                execl(exe.c_str(), exe.c_str(), path.c_str(), static_cast<char *>(nullptr));
                _exit(127);
            }
            const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
            sockaddr_un addr{};
            addr.sun_family = AF_UNIX;
            path.copy(addr.sun_path, sizeof addr.sun_path - 1);
            char byte = 'x';
            if (connect(fd, reinterpret_cast<const sockaddr *>(&addr), sizeof addr) != 0 || write(fd, &byte, 1) != 1)
                _exit(1);
            while (read(fd, &byte, 1) > 0) { }
            _exit(0);
        }
        conn = Fd(accept4(listener.get(), nullptr, nullptr, SOCK_CLOEXEC));
        REQUIRE(conn);
        char byte = 0;
        REQUIRE(read(conn.get(), &byte, 1) == 1);
    }

    // Closes our end: the peer reads EOF and exits.
    void stop()
    {
        conn.reset();
        REQUIRE(waitpid(child, nullptr, 0) == child);
        child = -1;
    }
};

uint64_t ownCgroupId()
{
    // The raw syscall: glibc before 2.43-8 (the blade) declares pidfd_open without extern "C".
    const Fd self(static_cast<int>(syscall(SYS_pidfd_open, getpid(), 0)));
    REQUIRE(self);
    pidfd_info info{};
    info.mask = PIDFD_INFO_CGROUPID;
    REQUIRE(ioctl(self.get(), PIDFD_GET_INFO, &info) == 0);
    return info.cgroupid;
}

} // namespace

TEST_CASE("A forked peer: pid, credentials, cgroup and exe come from the kernel")
{
    Rig rig;
    rig.start();
    auto peer = peerIdentity(rig.conn.get());
    REQUIRE(peer);
    CHECK(peer->pid == rig.child);
    CHECK(peer->uid == geteuid());
    CHECK(peer->gid == getegid());
    CHECK(peer->cgroupId == ownCgroupId());
    CHECK(peer->exe == selfExe());
    auto owner = ownerId(*peer);
    REQUIRE(owner);
    CHECK(text(*owner) == "exe:" + selfExe());

    pollfd p{ peer->pidfd.get(), POLLIN, 0 };
    CHECK(poll(&p, 1, 0) == 0); // alive
    rig.stop();
    CHECK(poll(&p, 1, 1000) == 1); // exited
}

TEST_CASE("An exec'd peer: the exe is the program it runs")
{
    Rig rig;
    const std::string helper = fs::canonical(helperPath());
    rig.start(helper);
    auto peer = peerIdentity(rig.conn.get());
    REQUIRE(peer);
    CHECK(peer->pid == rig.child);
    CHECK(peer->exe == helper);
    auto owner = ownerId(*peer);
    REQUIRE(owner);
    CHECK(text(*owner) == "exe:" + helper);
}

TEST_CASE("An exited peer is refused, reaped or not")
{
    SUBCASE("zombie")
    {
        Rig rig;
        rig.start();
        kill(rig.child, SIGKILL);
        siginfo_t info{};
        REQUIRE(waitid(P_PID, static_cast<id_t>(rig.child), &info, WEXITED | WNOWAIT) == 0); // not reaped
        auto peer = peerIdentity(rig.conn.get());
        REQUIRE_FALSE(peer);
        CHECK(peer.error().code == Errc::System);
        MESSAGE("zombie: errno ", peer.error().detail);
    }
    SUBCASE("reaped")
    {
        Rig rig;
        rig.start();
        kill(rig.child, SIGKILL);
        REQUIRE(waitpid(rig.child, nullptr, 0) == rig.child);
        rig.child = -1;
        auto peer = peerIdentity(rig.conn.get());
        REQUIRE_FALSE(peer);
        CHECK(peer.error().code == Errc::System);
        CHECK(peer.error().detail == ESRCH);
    }
}

TEST_CASE("Owner ids: a deleted executable is refused, so is a path over 255 bytes")
{
    SUBCASE("deleted")
    {
        Rig rig;
        const std::string copy = rig.dir + "/peer";
        fs::copy_file(helperPath(), copy);
        rig.start(copy);
        fs::remove(copy);
        auto peer = peerIdentity(rig.conn.get());
        REQUIRE(peer);
        CHECK(peer->exe == copy + " (deleted)");
        CHECK(ownerId(*peer).error().code == Errc::Policy);
    }
    SUBCASE("too long")
    {
        Rig rig;
        const std::string deep = rig.dir + "/" + std::string(200, 'd') + "/" + std::string(60, 'e');
        fs::create_directories(deep);
        const std::string copy = deep + "/peer";
        fs::copy_file(helperPath(), copy);
        rig.start(copy);
        auto peer = peerIdentity(rig.conn.get());
        REQUIRE(peer);
        CHECK(peer->exe == copy);
        CHECK(ownerId(*peer).error().code == Errc::TooLarge);
    }
    PeerIdentity relative;
    relative.exe = "peer";
    CHECK(ownerId(relative).error().code == Errc::Policy);
}

TEST_CASE("Not a socket, or not connected: refused")
{
    Fd file(open("/dev/null", O_RDONLY | O_CLOEXEC));
    CHECK(peerIdentity(file.get()).error().detail == ENOTSOCK);
    Fd unconnected(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    CHECK_FALSE(peerIdentity(unconnected.get()));
}

namespace {

Fd pidfdOf(pid_t pid)
{
    Fd fd(static_cast<int>(syscall(SYS_pidfd_open, pid, 0)));
    REQUIRE(fd);
    return fd;
}

// A child that waits on a pipe, so that its parent stays its parent until the test lets it go.
struct Waiter
{
    pid_t pid = -1;
    int release = -1;
    Waiter()
    {
        int fds[2];
        REQUIRE(pipe2(fds, O_CLOEXEC) == 0);
        pid = fork();
        REQUIRE(pid >= 0);
        if (pid == 0) {
            ::close(fds[1]); // else this copy of the write end keeps the read from ever seeing EOF
            char c;
            if (read(fds[0], &c, 1) < 0)
                _exit(1);
            _exit(0);
        }
        ::close(fds[0]);
        release = fds[1];
    }
    ~Waiter()
    {
        ::close(release);
        waitpid(pid, nullptr, 0);
    }
};

std::string selfName()
{
    char name[64] = {};
    const Fd fd(open("/proc/self/comm", O_RDONLY | O_CLOEXEC));
    const ssize_t n = read(fd.get(), name, sizeof name);
    REQUIRE(n > 0);
    return std::string(name, static_cast<size_t>(n - 1));
}

} // namespace

TEST_CASE("parentOf: a child's parent is this process, by exe and name; the parent's parent follows")
{
    Waiter w;
    auto parent = parentOf(pidfdOf(w.pid).get());
    REQUIRE(parent);
    CHECK(parent->exe == selfExe());
    CHECK(parent->name == selfName());
    auto grandparent = parentOf(parent->pidfd.get());
    if (getppid() > 1) {
        REQUIRE(grandparent);
        char link[PATH_MAX] = {};
        char path[48];
        std::snprintf(path, sizeof path, "/proc/%d/exe", static_cast<int>(getppid()));
        if (readlink(path, link, sizeof link - 1) > 0)
            CHECK(grandparent->exe == link);
        else
            CHECK(grandparent->exe.empty()); // our own parent hides its exe (non-dumpable)
    }
}

TEST_CASE("parentOf: a non-dumpable parent gives its name, never its exe")
{
    // A middle process that makes itself non-dumpable and forks the child the test asks about.
    int fds[2], report[2];
    REQUIRE(pipe2(fds, O_CLOEXEC) == 0);
    REQUIRE(pipe2(report, O_CLOEXEC) == 0);
    const pid_t middle = fork();
    REQUIRE(middle >= 0);
    if (middle == 0) {
        prctl(PR_SET_NAME, "hiddenparent");
        prctl(PR_SET_DUMPABLE, 0);
        ::close(fds[1]);
        ::close(report[0]);
        const pid_t child = fork();
        if (child == 0) {
            char c;
            if (read(fds[0], &c, 1) < 0)
                _exit(1);
            _exit(0);
        }
        if (write(report[1], &child, sizeof child) != sizeof child)
            _exit(1);
        waitpid(child, nullptr, 0);
        _exit(0);
    }
    ::close(fds[0]);
    ::close(report[1]);
    pid_t child = -1;
    REQUIRE(read(report[0], &child, sizeof child) == sizeof child);
    ::close(report[0]);
    auto parent = parentOf(pidfdOf(child).get());
    ::close(fds[1]);
    waitpid(middle, nullptr, 0);
    REQUIRE(parent);
    CHECK(parent->name == "hiddenparent");
    if (geteuid() != 0) // root (CAP_SYS_PTRACE) still reads a non-dumpable process's exe
        CHECK(parent->exe.empty());
}
