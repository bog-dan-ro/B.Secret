// SPDX-License-Identifier: GPL-3.0-or-later
// Whether a peer is "clean" for single sign-on (handoff 05, SSO2 and S3; docs/sso.md): nobody traces it,
// every file it has mapped executable is a system file, and Yama keeps everyone but its ancestors from
// attaching later. Checked by the broker at each release request; the core decides.
//
// A system file: owned by root, and neither it nor any directory above it writable by this process's
// user (the kernel's answer: groups, ACLs and read-only mounts included), and the path still names the
// mapped file (its device and inode). Anonymous executable memory is not judged (S3, choice A): on sparc64
// every process has some (the bss of every RWE data segment, the heap), and it holds no file to judge.
#pragma once

#include <cstdint>
#include <string_view>
#include <sys/types.h>

namespace bsecret::identity {

enum class Clean : uint8_t {
    Yes = 0,
    NotChecked = 1, // not a release: nothing was checked
    Mapping = 2, // an executable mapping is not a system file (also: deleted, memfd, replaced)
    Traced = 3, // TracerPid is not 0
    Yama = 4, // no Yama, or ptrace_scope 0: any process of the user could attach after the check
    Unreadable = 5, // the process's /proc files could not be read (gone, or not ours to read)
};
constexpr Clean kLastClean = Clean::Unreadable;
// "yes", "not-checked", "mapping", "traced", "yama", "unreadable": for the audit log.
std::string_view cleanName(Clean clean);

// The process pidfd names, whose pid (in our pid namespace) is pid. In this order: TracerPid, the mappings,
// Yama; the first failure is the answer.
Clean cleanCheck(int pidfd, pid_t pid);

// The mappings test alone, on the text of a /proc/<pid>/maps: every file-backed executable mapping a
// system file. For tests.
bool systemMappings(std::string_view maps);

// /proc/sys/kernel/yama/ptrace_scope; -1 without Yama.
int ptraceScope();

} // namespace bsecret::identity
