// SPDX-License-Identifier: GPL-3.0-or-later
// The single sign-on check (identity/Clean, docs/sso.md): the pidfd inode, the maps judgment on synthetic
// lines with real files, and the whole check on real children: a system program, a copy of this test, a
// traced one. Expectations follow the machine: Yama 0 (the host) answers Yama for a clean program, and for
// root nothing is a system file (root may write every file).
#include "identity/Clean.hpp"
#include "identity/Identity.hpp"

#include <doctest/doctest.h>

#include <climits>
#include <csignal>
#include <cstdio>
#include <filesystem>
#include <spawn.h>
#include <string>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

using namespace bsecret;
using namespace bsecret::identity;
namespace fs = std::filesystem;
using namespace std::chrono_literals;

namespace {

const std::string kSleep = fs::canonical("/usr/bin/sleep");

Fd pidfdOf(pid_t pid)
{
    return Fd(static_cast<int>(syscall(SYS_pidfd_open, pid, 0)));
}

std::string exeOf(pid_t pid)
{
    std::string exe(PATH_MAX, '\0');
    const ssize_t n = readlink(("/proc/" + std::to_string(pid) + "/exe").c_str(), exe.data(), exe.size());
    exe.resize(n > 0 ? static_cast<size_t>(n) : 0);
    return exe;
}

// A maps line for path as the kernel writes it, with path's own device and inode (or the given inode).
std::string mapsLine(std::string_view perms, const std::string &path, uint64_t inode = 0)
{
    struct stat st{};
    REQUIRE(stat(path.c_str(), &st) == 0);
    char line[PATH_MAX + 128];
    std::snprintf(line, sizeof line, "7f0000000000-7f0000001000 %.*s 00000000 %02x:%02x %llu                 %s\n",
                  static_cast<int>(perms.size()), perms.data(), ::major(st.st_dev), ::minor(st.st_dev),
                  static_cast<unsigned long long>(inode ? inode : st.st_ino), path.c_str());
    return line;
}

// What a clean system program gets here: root writes everything; without Yama anyone may attach later.
Clean expectedForSystemProgram()
{
    if (geteuid() == 0)
        return Clean::Mapping;
    return ptraceScope() >= 1 ? Clean::Yes : Clean::Yama;
}

// A child running /usr/bin/sleep, killed and reaped at the end.
struct Sleeper
{
    pid_t pid = -1;
    Sleeper()
    {
        std::string arg0 = kSleep, arg1 = "30";
        char *argv[] = { arg0.data(), arg1.data(), nullptr };
        char *envp[] = { nullptr };
        REQUIRE(posix_spawn(&pid, kSleep.c_str(), nullptr, nullptr, argv, envp) == 0);
        for (int i = 0; i < 300 && exeOf(pid) != kSleep; ++i)
            std::this_thread::sleep_for(10ms);
        REQUIRE(exeOf(pid) == kSleep);
    }
    Sleeper(const Sleeper &) = delete;
    Sleeper &operator=(const Sleeper &) = delete;
    ~Sleeper()
    {
        kill(pid, SIGKILL);
        waitpid(pid, nullptr, 0);
    }
};

} // namespace

TEST_CASE("A pidfd's inode names its process: the same for every pidfd of it, another for another process")
{
    Sleeper one, two;
    auto a = pidfdIdentity(pidfdOf(one.pid));
    auto b = pidfdIdentity(pidfdOf(one.pid));
    auto c = pidfdIdentity(pidfdOf(two.pid));
    REQUIRE(a);
    REQUIRE(b);
    REQUIRE(c);
    CHECK(a->inode != 0);
    CHECK(a->inode == b->inode);
    CHECK(a->inode != c->inode);
    struct stat st{};
    REQUIRE(fstat(a->pidfd.get(), &st) == 0);
    CHECK(a->inode == st.st_ino);
}

TEST_CASE("systemMappings: every file-backed executable mapping a system file; anonymous memory not judged")
{
    const bool root = geteuid() == 0;
    const std::string self = fs::canonical("/proc/self/exe");
    const std::string sleepLine = mapsLine("r-xp", kSleep);

    CHECK(systemMappings(sleepLine) == !root);
    // Anonymous executable memory (sparc64's bss and heap, a JIT) and pseudo mappings are not judged (S3, A).
    CHECK(systemMappings(sleepLine + "7f0000002000-7f0000003000 rwxp 00000000 00:00 0 \n"
                         + "7f0000004000-7f0000005000 rwxp 00000000 00:00 0                          [heap]\n"
                         + "7f0000006000-7f0000007000 r-xp 00000000 00:00 0                          [vdso]\n")
          == !root);
    // A file that is not executable here is not judged: this test's own binary, read-only.
    CHECK(systemMappings(sleepLine + mapsLine("r--p", self)) == !root);
    // This test's binary executable: the user can write it or a directory above it.
    CHECK_FALSE(systemMappings(sleepLine + mapsLine("r-xp", self)));
    // The path no longer names the mapped file (replaced): another inode.
    CHECK_FALSE(systemMappings(mapsLine("r-xp", kSleep, 1)));
    // Deleted files and memfd code.
    CHECK_FALSE(
            systemMappings(sleepLine + "7f0000002000-7f0000003000 r-xp 00000000 00:01 4242 /usr/lib/x.so (deleted)\n"));
    CHECK_FALSE(systemMappings(sleepLine
                               + "7f0000002000-7f0000003000 r-xp 00000000 00:01 4242 /memfd:JITCode (deleted)\n"));
    // Not a path, or a malformed line.
    CHECK_FALSE(systemMappings(sleepLine + "7f0000002000-7f0000003000 r-xp 00000000 00:01 4242 x.so\n"));
    CHECK_FALSE(systemMappings(sleepLine + "7f0000002000-7f0000003000 r-xp 00000000\n"));
    CHECK_FALSE(systemMappings(sleepLine + "7f0000002000-7f0000003000 r-xp 00000000 zz:01 4242 /usr/bin/x\n"));
    // Nothing file-backed and executable: a zombie's empty maps, or only anonymous memory.
    CHECK_FALSE(systemMappings(""));
    CHECK_FALSE(systemMappings("7f0000002000-7f0000003000 rwxp 00000000 00:00 0 \n"));
}

TEST_CASE("cleanCheck: a system program; a copy of this test; a traced one; the names")
{
    {
        Sleeper s;
        const Fd pidfd = pidfdOf(s.pid);
        CHECK(cleanCheck(pidfd.get(), s.pid) == expectedForSystemProgram());
        // The pidfd must name the pid: another process's pidfd is refused.
        const Fd self = pidfdOf(getpid());
        CHECK(cleanCheck(self.get(), s.pid) == Clean::Unreadable);
    }
    {
        const pid_t child = fork();
        REQUIRE(child >= 0);
        if (child == 0) {
            pause();
            _exit(0);
        }
        const Fd pidfd = pidfdOf(child);
        CHECK(cleanCheck(pidfd.get(), child) == Clean::Mapping); // this test's binary is no system file
        kill(child, SIGKILL);
        waitpid(child, nullptr, 0);
    }
    {
        Sleeper s;
        const Fd pidfd = pidfdOf(s.pid);
        if (ptrace(PTRACE_SEIZE, s.pid, nullptr, nullptr) == 0) {
            CHECK(cleanCheck(pidfd.get(), s.pid) == Clean::Traced); // checked first, whoever runs the test
        } else {
            MESSAGE("PTRACE_SEIZE of our own child refused (Yama 2 or 3?): traced case skipped");
        }
    }
    {
        // An exited, unreaped process: nothing mapped.
        const pid_t child = fork();
        REQUIRE(child >= 0);
        if (child == 0)
            _exit(0);
        const Fd pidfd = pidfdOf(child);
        siginfo_t info{};
        REQUIRE(waitid(P_PID, static_cast<id_t>(child), &info, WEXITED | WNOWAIT) == 0);
        CHECK(cleanCheck(pidfd.get(), child) != Clean::Yes);
        waitpid(child, nullptr, 0);
        CHECK(cleanCheck(pidfd.get(), child) == Clean::Unreadable); // reaped: no /proc directory
    }
    CHECK(cleanName(Clean::Yes) == "yes");
    CHECK(cleanName(Clean::Yama) == "yama");
    CHECK(cleanName(Clean::Mapping) == "mapping");
}
