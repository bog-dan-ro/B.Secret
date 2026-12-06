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

namespace bsecret::identity {

struct PeerIdentity
{
    Fd pidfd; // POLLIN once the process has exited
    pid_t pid = 0; // in our pid namespace; for logs only, never to look the process up again
    uid_t uid = 0; // effective
    gid_t gid = 0; // effective
    uint64_t cgroupId = 0; // the cgroup v2 directory's file handle (advisory: the user can move processes)
    std::string exe; // as the kernel reports it, " (deleted)" suffix included
};

// The connecting process of socket. Errc::System with errno: ESRCH (or ENOENT) if it has exited.
Result<PeerIdentity> peerIdentity(int socket);
// The same from a pidfd obtained elsewhere (SCM_PIDFD, a D-Bus ProcessFD).
Result<PeerIdentity> pidfdIdentity(Fd pidfd);

// The owner id the vault binds secrets to: "exe:" followed by the executable's path. Errc::Policy for
// an executable that no longer exists under its path (deleted or replaced: " (deleted)", which also
// covers memfd and other anonymous executables); TooLarge above the format's 255 bytes.
Result<Bytes> ownerId(const PeerIdentity &peer);

} // namespace bsecret::identity
