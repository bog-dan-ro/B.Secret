// SPDX-License-Identifier: GPL-3.0-or-later
#include "Identity.hpp"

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

} // namespace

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
