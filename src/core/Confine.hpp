// SPDX-License-Identifier: GPL-3.0-or-later
// bsecret-core's confinement (docs/hardening.md), applied once the vault is locked and the broker is
// running, before the first request. In this order: its own user, network and IPC namespaces with no
// capabilities (after the broker's spawn: a program exec'd inside its user's namespace can be traced by
// that user); non-dumpable; no_new_privs; a Landlock ruleset that leaves the vault directory, the
// libraries (read only, so no exec), pcscd, the TPM and the log socket, and nothing of the network,
// other processes' signals or abstract sockets; MDWE (not on sparc64, where it breaks every later
// dlopen); a seccomp filter on x86_64 and sparc64. What the kernel lacks or the system refuses is
// reported, not fatal; a measure the kernel offers that cannot be applied is an error (the core then
// exits).
#pragma once

#include "base/Error.hpp"

#include <string>
#include <vector>

namespace bsecret::core {

struct Policy
{
    std::string vaultDir;
    std::string pcscd = "/run/pcscd"; // the directory of pcscd's socket
    bool tpm = false; // the TPM devices and the system bus (tabrmd)
    std::string logSocket = "/dev/log"; // syslog: its directory, which survives a journald restart
};

struct Confinement
{
    std::vector<std::string> applied; // "userns", "nnp", "landlock:12", "mdwe", "seccomp"
    std::vector<std::string> missing; // what this kernel or system lacks, and rule paths that do not exist
};

Result<Confinement> confine(const Policy &policy);

} // namespace bsecret::core
