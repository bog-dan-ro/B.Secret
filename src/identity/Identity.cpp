// SPDX-License-Identifier: GPL-3.0-or-later
#include "Identity.hpp"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <fcntl.h>
#include <string_view>
#include <sys/ioctl.h>
// glibc >= 2.42 (PIDFD_GET_INFO; <linux/pidfd.h> clashes with <fcntl.h>). Before Debian's 2.43-8 it
// has no extern "C" and no include guard: use only its struct and constants, include it once.
#include <sys/pidfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

namespace bsecret::identity {

namespace {

constexpr std::string_view kDeleted = " (deleted)";
constexpr std::string_view kExePrefix = "exe:";
constexpr size_t kMaxOwner = 255;

std::unexpected<Error> systemFail()
{
    return fail(Errc::System, errno);
}

bool getInfo(int pidfd, pidfd_info &info, uint64_t mask)
{
    info = {};
    info.mask = mask;
    return ioctl(pidfd, PIDFD_GET_INFO, &info) == 0 && (info.mask & mask) == mask;
}

// Open /proc/<pid> and only then confirm the pidfd still names that pid: until its process is reaped
// the pid cannot be reused, so the directory belongs to it, and a directory of a reaped process
// fails every later lookup. A zombie still answers PIDFD_GET_INFO, but its exe link is gone.
Result<std::string> readExe(int pidfd, pid_t pid)
{
    char dir[32];
    std::snprintf(dir, sizeof dir, "/proc/%d", static_cast<int>(pid));
    const Fd dfd(open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (!dfd)
        return systemFail();
    pidfd_info again;
    if (!getInfo(pidfd, again, PIDFD_INFO_PID))
        return systemFail();
    if (again.pid != static_cast<uint32_t>(pid))
        return fail(Errc::System, ESRCH);
    std::string exe(PATH_MAX, '\0');
    const ssize_t n = readlinkat(dfd.get(), "exe", exe.data(), exe.size());
    if (n < 0)
        return systemFail();
    if (static_cast<size_t>(n) == exe.size())
        return fail(Errc::TooLarge);
    exe.resize(static_cast<size_t>(n));
    return exe;
}

// /proc/<pid>/comm, checked against the pidfd like the exe.
Result<std::string> readName(int pidfd, pid_t pid)
{
    char path[48];
    std::snprintf(path, sizeof path, "/proc/%d/comm", static_cast<int>(pid));
    const Fd fd(open(path, O_RDONLY | O_CLOEXEC));
    if (!fd)
        return systemFail();
    pidfd_info again;
    if (!getInfo(pidfd, again, PIDFD_INFO_PID) || again.pid != static_cast<uint32_t>(pid))
        return fail(Errc::System, ESRCH);
    char name[64];
    const ssize_t n = read(fd.get(), name, sizeof name);
    if (n < 0)
        return systemFail();
    std::string s(name, static_cast<size_t>(n));
    while (!s.empty() && s.back() == '\n')
        s.pop_back();
    return s;
}

} // namespace

Result<Ancestor> parentOf(int pidfd)
{
    pidfd_info info;
    if (!getInfo(pidfd, info, PIDFD_INFO_PID))
        return systemFail();
    if (info.ppid <= 1)
        return fail(Errc::NotFound);
    const auto ppid = static_cast<pid_t>(info.ppid);
    Fd parent(static_cast<int>(syscall(SYS_pidfd_open, ppid, 0)));
    if (!parent)
        return systemFail();
    pidfd_info again;
    if (!getInfo(pidfd, again, PIDFD_INFO_PID))
        return systemFail();
    if (again.ppid != info.ppid)
        return fail(Errc::System, ESRCH); // reparented meanwhile: the pid may name another process now
    Ancestor a;
    auto name = readName(parent.get(), ppid);
    if (!name)
        return std::unexpected(name.error());
    a.name = std::move(*name);
    if (auto exe = readExe(parent.get(), ppid))
        a.exe = std::move(*exe);
    else if (exe.error().code != Errc::System || (exe.error().detail != EACCES && exe.error().detail != EPERM))
        return std::unexpected(exe.error());
    a.pidfd = std::move(parent);
    return a;
}

Result<PeerIdentity> pidfdIdentity(Fd pidfd)
{
    pidfd_info info;
    if (!getInfo(pidfd.get(), info, PIDFD_INFO_PID | PIDFD_INFO_CREDS | PIDFD_INFO_CGROUPID))
        return systemFail();
    PeerIdentity peer;
    peer.pid = static_cast<pid_t>(info.pid);
    peer.uid = info.euid;
    peer.gid = info.egid;
    peer.cgroupId = info.cgroupid;
    struct stat st;
    if (fstat(pidfd.get(), &st) != 0)
        return systemFail();
    peer.inode = static_cast<uint64_t>(st.st_ino);
    auto exe = readExe(pidfd.get(), peer.pid);
    if (!exe)
        return std::unexpected(exe.error());
    peer.exe = std::move(*exe);
    peer.pidfd = std::move(pidfd);
    return peer;
}

Result<PeerIdentity> peerIdentity(int socket)
{
    int fd = -1;
    socklen_t len = sizeof fd;
    if (getsockopt(socket, SOL_SOCKET, SO_PEERPIDFD, &fd, &len) != 0)
        return systemFail();
    return pidfdIdentity(Fd(fd));
}

Result<std::vector<std::string>> commandLine(const PeerIdentity &peer, size_t limit)
{
    char path[48];
    std::snprintf(path, sizeof path, "/proc/%d/cmdline", static_cast<int>(peer.pid));
    const Fd fd(open(path, O_RDONLY | O_CLOEXEC));
    if (!fd)
        return systemFail();
    pidfd_info again;
    if (!getInfo(peer.pidfd.get(), again, PIDFD_INFO_PID) || again.pid != static_cast<uint32_t>(peer.pid))
        return fail(Errc::System, ESRCH);
    std::string text(limit, '\0');
    size_t length = 0;
    while (length < limit) {
        const ssize_t n = read(fd.get(), text.data() + length, limit - length);
        if (n < 0)
            return systemFail();
        if (n == 0)
            break;
        length += static_cast<size_t>(n);
    }
    text.resize(length);
    std::vector<std::string> argv;
    for (size_t start = 0; start < text.size();) {
        const size_t end = std::min(text.find('\0', start), text.size());
        argv.emplace_back(text, start, end - start);
        start = end + 1;
    }
    return argv;
}

Result<Bytes> ownerId(const PeerIdentity &peer)
{
    if (peer.exe.empty() || peer.exe.front() != '/' || peer.exe.ends_with(kDeleted))
        return fail(Errc::Policy);
    if (kExePrefix.size() + peer.exe.size() > kMaxOwner)
        return fail(Errc::TooLarge);
    Bytes owner(kExePrefix.begin(), kExePrefix.end());
    owner.insert(owner.end(), peer.exe.begin(), peer.exe.end());
    return owner;
}

} // namespace bsecret::identity
