// SPDX-License-Identifier: GPL-3.0-or-later
// Who is on the other end of a connected AF_UNIX socket, from the kernel only: SO_PEERPIDFD (the
// process that connected, pinned at connect time, never a numeric pid), PIDFD_GET_INFO (pid,
// credentials and cgroup in one call), and /proc/<pid>/exe opened so that it cannot belong to a
// recycled pid.
//
// Limit (design §2, Class B): the pidfd follows its process across exec, and the socket may be held by
// another process that inherited it. A peer can connect, fork, and exec a trusted binary in the
// connected process while the child keeps the socket; the exe then names the trusted binary. For an
// unconfined native program this gives nothing a poisoned launch does not (exec the trusted binary with
// LD_PRELOAD), which decision 1 accepts as unbounded: the consent prompt is the boundary there.
#pragma once

#include "base/Bytes.hpp"
#include "base/Error.hpp"
#include "base/Fd.hpp"

#include <cstdint>
#include <string>
#include <sys/types.h>
#include <vector>

namespace bsecret::identity {

struct PeerIdentity
{
    Fd pidfd; // POLLIN once the process has exited
    pid_t pid = 0; // in our pid namespace; for logs only, never to look the process up again
    uid_t uid = 0; // effective
    gid_t gid = 0; // effective
    uint64_t cgroupId = 0; // the cgroup v2 directory's file handle (advisory: the user can move processes)
    uint64_t inode = 0; // the pidfd's inode: names this process for the boot, never reused (pidfs, 64-bit)
    std::string exe; // as the kernel reports it, " (deleted)" suffix included
};

// The connecting process of socket. Errc::System with errno: ESRCH (or ENOENT) if it has exited.
Result<PeerIdentity> peerIdentity(int socket);
// The same from a pidfd obtained elsewhere (SCM_PIDFD, a D-Bus ProcessFD).
Result<PeerIdentity> pidfdIdentity(Fd pidfd);

// A process the peer descends from (askpass's requester and who started it, handoff 05).
struct Ancestor
{
    Fd pidfd;
    std::string exe; // empty: not readable — a non-dumpable process hides it from the user's other processes
    std::string name; // its comm: the name the process gives itself, a hint only
};
// The parent of the process pidfd names. Race-free: the parent's pidfd is opened by the child's ppid and
// kept only if the child's ppid is unchanged afterwards (a parent that had died would have left the child
// reparented). NotFound when the parent is pid 1 or outside our pid namespace.
Result<Ancestor> parentOf(int pidfd);

// The peer's arguments as /proc/<pid>/cmdline has them — what the process left there, so only as good as the
// executable is (the SSH agent reads ssh's destination, handoff 05 B). At most limit bytes; checked
// against the pidfd like the exe.
Result<std::vector<std::string>> commandLine(const PeerIdentity &peer, size_t limit = 16 * 1024);

// The owner id the vault binds secrets to: "exe:" followed by the executable's path. Errc::Policy for
// an executable that no longer exists under its path (deleted or replaced: " (deleted)", which also
// covers memfd and other anonymous executables); TooLarge above the format's 255 bytes.
Result<Bytes> ownerId(const PeerIdentity &peer);

} // namespace bsecret::identity
