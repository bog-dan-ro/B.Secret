// SPDX-License-Identifier: GPL-3.0-or-later
#include "Confine.hpp"

#include "base/Fd.hpp"
#include "base/Process.hpp"

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <linux/capability.h>
#include <sched.h>
#include <string_view>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
#if defined(__x86_64__) || (defined(__sparc__) && defined(__arch64__))
#  define BSECRET_SECCOMP_FILTER
#  include <cstddef>
#  include <linux/audit.h>
#  include <linux/filter.h>
#  include <linux/seccomp.h>
#endif

namespace bsecret::core {

namespace {

// The Landlock UAPI (linux/landlock.h, ABI 12), here because the build machines' headers are older.
// The same syscall numbers on every architecture.
constexpr long kSysCreateRuleset = 444;
constexpr long kSysAddRule = 445;
constexpr long kSysRestrictSelf = 446;

struct RulesetAttr
{
    uint64_t handledAccessFs = 0;
    uint64_t handledAccessNet = 0;
    uint64_t scoped = 0;
    uint64_t quietAccessFs = 0;
    uint64_t quietAccessNet = 0;
    uint64_t quietScoped = 0;
    uint64_t handledPermissions = 0;
};

struct [[gnu::packed]] PathBeneathAttr
{
    uint64_t allowedAccess;
    int32_t parentFd;
};

constexpr uint32_t kCreateRulesetVersion = 1;
constexpr int kRulePathBeneath = 1;

constexpr uint64_t kFsWriteFile = 1ull << 1;
constexpr uint64_t kFsReadFile = 1ull << 2;
constexpr uint64_t kFsReadDir = 1ull << 3;
constexpr uint64_t kFsRemoveFile = 1ull << 5;
constexpr uint64_t kFsMakeReg = 1ull << 8;
constexpr uint64_t kFsResolveUnix = 1ull << 16;

// Every right of the running ABI: everything not granted below is refused.
uint64_t fsRights(int abi)
{
    uint64_t rights = (1ull << 13) - 1; // ABI 1: EXECUTE .. MAKE_SYM
    if (abi >= 2)
        rights |= 1ull << 13; // REFER
    if (abi >= 3)
        rights |= 1ull << 14; // TRUNCATE
    if (abi >= 5)
        rights |= 1ull << 15; // IOCTL_DEV
    if (abi >= 9)
        rights |= kFsResolveUnix;
    return rights;
}

uint64_t netRights(int abi)
{
    uint64_t rights = 0;
    if (abi >= 4)
        rights |= 3; // BIND_TCP, CONNECT_TCP
    if (abi >= 10)
        rights |= 12; // BIND_UDP, CONNECT_SEND_UDP
    return rights;
}

bool writeFile(const char *path, std::string_view text)
{
    const Fd fd(open(path, O_WRONLY | O_CLOEXEC));
    return fd && write(fd.get(), text.data(), text.size()) == static_cast<ssize_t>(text.size());
}

// Own user, network and IPC namespaces, uid and gid mapped to themselves, no capabilities in them.
// false: the system refuses user namespaces (a sysctl, AppArmor, the namespace limit).
Result<bool> enterNamespaces()
{
    const uid_t uid = geteuid();
    const gid_t gid = getegid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWIPC) != 0) {
        if (errno == EPERM || errno == ENOSPC || errno == EINVAL || errno == EUSERS)
            return false;
        return fail(Errc::System, errno);
    }
    // The maps can only be written while dumpable; nothing secret is in memory yet.
    char uidMap[48], gidMap[48];
    std::snprintf(uidMap, sizeof uidMap, "%u %u 1", uid, uid);
    std::snprintf(gidMap, sizeof gidMap, "%u %u 1", gid, gid);
    prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
    const bool mapped = writeFile("/proc/self/setgroups", "deny") && writeFile("/proc/self/uid_map", uidMap)
            && writeFile("/proc/self/gid_map", gidMap);
    const int err = errno;
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    if (!mapped)
        return fail(Errc::System, err);
    __user_cap_header_struct header{ _LINUX_CAPABILITY_VERSION_3, 0 };
    __user_cap_data_struct data[_LINUX_CAPABILITY_U32S_3]{};
    if (syscall(SYS_capset, &header, data) != 0)
        return fail(Errc::System, errno);
    return true;
}

// One path-beneath rule; a path that does not exist is skipped (and reported unless it is optional).
Result<void> allow(int ruleset, const std::string &path, uint64_t access, bool optional, Confinement &out)
{
    if (access == 0)
        return {}; // a right this ABI does not have: not restricted either
    const Fd fd(open(path.c_str(), O_PATH | O_CLOEXEC));
    if (!fd) {
        if (errno != ENOENT)
            return fail(Errc::System, errno);
        if (!optional)
            out.missing.push_back(path);
        return {};
    }
    const PathBeneathAttr rule{ access, fd.get() };
    if (syscall(kSysAddRule, ruleset, kRulePathBeneath, &rule, 0) != 0)
        return fail(Errc::System, errno);
    return {};
}

std::string parentOf(const std::string &path)
{
    char real[PATH_MAX];
    if (!realpath(path.c_str(), real))
        return path; // reported missing by allow()
    const std::string resolved(real);
    return resolved.substr(0, std::max<size_t>(resolved.rfind('/'), 1));
}

Result<void> landlock(const Policy &policy, Confinement &out)
{
    const long abi = syscall(kSysCreateRuleset, nullptr, 0, kCreateRulesetVersion);
    if (abi < 0) {
        if (errno == ENOSYS || errno == EOPNOTSUPP) {
            out.missing.push_back("landlock");
            return {};
        }
        return fail(Errc::System, errno);
    }
    RulesetAttr attr;
    attr.handledAccessFs = fsRights(static_cast<int>(abi));
    attr.handledAccessNet = netRights(static_cast<int>(abi));
    if (abi >= 6)
        attr.scoped = 3; // abstract unix sockets, signals
    if (abi >= 12)
        attr.handledPermissions = 3; // namespace use, capability use
    const Fd ruleset(static_cast<int>(syscall(kSysCreateRuleset, &attr, sizeof attr, 0)));
    if (!ruleset)
        return fail(Errc::System, errno);

    const uint64_t fs = attr.handledAccessFs;
    const uint64_t resolve = fs & kFsResolveUnix;
    struct Rule
    {
        std::string path;
        uint64_t access;
        bool optional;
    };
    std::vector<Rule> rules = {
        { policy.vaultDir, kFsReadFile | kFsWriteFile | kFsReadDir | kFsMakeReg | kFsRemoveFile, false },
        // dlopen needs READ_FILE only: without EXECUTE no exec anywhere.
        { "/usr/lib", kFsReadFile, true },
        { "/lib", kFsReadFile, true },
        { "/usr/lib64", kFsReadFile, true },
        { "/lib64", kFsReadFile, true },
        { "/etc/ld.so.cache", kFsReadFile, true },
        { policy.pcscd, resolve, false },
        { parentOf(policy.logSocket), resolve, false },
    };
#ifdef BSECRET_SANITIZED
    // Test builds only: LeakSanitizer reads the process's own task list and maps at exit.
    rules.push_back({ "/proc/self", kFsReadFile | kFsReadDir, false });
#endif
    if (policy.tpm) {
        rules.push_back({ "/dev/tpmrm0", kFsReadFile | kFsWriteFile, false });
        rules.push_back({ "/dev/tpm0", kFsReadFile | kFsWriteFile, true });
        rules.push_back({ "/run/dbus/system_bus_socket", resolve, true }); // tabrmd's TCTI
    }
    for (const Rule &r : rules) {
        if (auto added = allow(ruleset.get(), r.path, r.access, r.optional, out); !added)
            return added;
    }
    if (syscall(kSysRestrictSelf, ruleset.get(), 0) != 0)
        return fail(Errc::System, errno);

    out.applied.push_back("landlock:" + std::to_string(abi));
    if (abi < 4)
        out.missing.push_back("landlock-tcp");
    if (abi < 6)
        out.missing.push_back("landlock-scopes");
    if (abi < 9)
        out.missing.push_back("landlock-unix");
    if (abi < 10)
        out.missing.push_back("landlock-udp");
    if (abi < 12)
        out.missing.push_back("landlock-permissions");
    return {};
}

#ifdef BSECRET_SECCOMP_FILTER
// Kills any other ABI; socket() only for AF_UNIX; no new namespaces; no io_uring, whose operations would
// bypass this filter. clone3 cannot be inspected: ENOSYS, glibc falls back to clone. false: the kernel has
// no filter mode.
Result<bool> installFilter()
{
    constexpr uint32_t kNewNamespaces =
            CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET;
    const auto load = [](uint32_t offset) { return sock_filter BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offset); };
    const auto jump = [](uint16_t op, uint32_t k, uint8_t at, uint8_t yes, uint8_t no) {
        return sock_filter{ static_cast<uint16_t>(BPF_JMP | op | BPF_K), static_cast<uint8_t>(yes - at - 1),
                            static_cast<uint8_t>(no - at - 1), k };
    };
    const auto ret = [](uint32_t k) { return sock_filter BPF_STMT(BPF_RET | BPF_K, k); };
#  if defined(__x86_64__)
    // x32 calls are 64-bit calls with this bit set.
    constexpr uint32_t kX32 = 0x40000000;
    enum : uint8_t { kAllow = 16, kKill, kEperm, kEnosys, kEafnosupport };
    const sock_filter program[] = {
        /*  0 */ load(offsetof(seccomp_data, arch)),
        /*  1 */ jump(BPF_JEQ, AUDIT_ARCH_X86_64, 1, 2, kKill),
        /*  2 */ load(offsetof(seccomp_data, nr)),
        /*  3 */ jump(BPF_JGE, kX32, 3, kKill, 4),
        /*  4 */ jump(BPF_JEQ, __NR_socket, 4, 5, 7),
        /*  5 */ load(offsetof(seccomp_data, args[0])),
        /*  6 */ jump(BPF_JEQ, AF_UNIX, 6, kAllow, kEafnosupport),
        /*  7 */ jump(BPF_JEQ, __NR_clone, 7, 8, 10),
        /*  8 */ load(offsetof(seccomp_data, args[0])),
        /*  9 */ jump(BPF_JSET, kNewNamespaces, 9, kEperm, kAllow),
        /* 10 */ jump(BPF_JEQ, __NR_unshare, 10, kEperm, 11),
        /* 11 */ jump(BPF_JEQ, __NR_setns, 11, kEperm, 12),
        /* 12 */ jump(BPF_JEQ, __NR_clone3, 12, kEnosys, 13),
        /* 13 */ jump(BPF_JEQ, __NR_io_uring_setup, 13, kEnosys, 14),
        /* 14 */ jump(BPF_JEQ, __NR_io_uring_enter, 14, kEnosys, 15),
        /* 15 */ jump(BPF_JEQ, __NR_io_uring_register, 15, kEnosys, kAllow),
        /* 16 */ ret(SECCOMP_RET_ALLOW),
        /* 17 */ ret(SECCOMP_RET_KILL_PROCESS),
        /* 18 */ ret(SECCOMP_RET_ERRNO | EPERM),
        /* 19 */ ret(SECCOMP_RET_ERRNO | ENOSYS),
        /* 20 */ ret(SECCOMP_RET_ERRNO | EAFNOSUPPORT),
    };
#  else
    // sparc64: the 32-bit ABI ("ta 0x10", from any task) is another architecture. Arguments are 64-bit
    // and big-endian: the low word, all the kernel reads of an int or of clone's flags, is at +4.
    // socketcall's arguments are behind a pointer: socketcall(SYS_SOCKET) gets ENOSYS (glibc calls
    // socket() directly, and only bind and listen through socketcall).
    constexpr uint32_t kLow = 4;
    constexpr uint32_t kSysSocket = 1; // SYS_SOCKET, linux/net.h
    enum : uint8_t { kAllow = 18, kKill, kEperm, kEnosys, kEafnosupport };
    const sock_filter program[] = {
        /*  0 */ load(offsetof(seccomp_data, arch)),
        /*  1 */ jump(BPF_JEQ, AUDIT_ARCH_SPARC64, 1, 2, kKill),
        /*  2 */ load(offsetof(seccomp_data, nr)),
        /*  3 */ jump(BPF_JEQ, __NR_socket, 3, 4, 6),
        /*  4 */ load(offsetof(seccomp_data, args[0]) + kLow),
        /*  5 */ jump(BPF_JEQ, AF_UNIX, 5, kAllow, kEafnosupport),
        /*  6 */ jump(BPF_JEQ, __NR_socketcall, 6, 7, 9),
        /*  7 */ load(offsetof(seccomp_data, args[0]) + kLow),
        /*  8 */ jump(BPF_JEQ, kSysSocket, 8, kEnosys, kAllow),
        /*  9 */ jump(BPF_JEQ, __NR_clone, 9, 10, 12),
        /* 10 */ load(offsetof(seccomp_data, args[0]) + kLow),
        /* 11 */ jump(BPF_JSET, kNewNamespaces, 11, kEperm, kAllow),
        /* 12 */ jump(BPF_JEQ, __NR_unshare, 12, kEperm, 13),
        /* 13 */ jump(BPF_JEQ, __NR_setns, 13, kEperm, 14),
        /* 14 */ jump(BPF_JEQ, __NR_clone3, 14, kEnosys, 15),
        /* 15 */ jump(BPF_JEQ, __NR_io_uring_setup, 15, kEnosys, 16),
        /* 16 */ jump(BPF_JEQ, __NR_io_uring_enter, 16, kEnosys, 17),
        /* 17 */ jump(BPF_JEQ, __NR_io_uring_register, 17, kEnosys, kAllow),
        /* 18 */ ret(SECCOMP_RET_ALLOW),
        /* 19 */ ret(SECCOMP_RET_KILL_PROCESS),
        /* 20 */ ret(SECCOMP_RET_ERRNO | EPERM),
        /* 21 */ ret(SECCOMP_RET_ERRNO | ENOSYS),
        /* 22 */ ret(SECCOMP_RET_ERRNO | EAFNOSUPPORT),
    };
#  endif
    static_assert(sizeof program / sizeof program[0] == kEafnosupport + 1);
    const sock_fprog prog{ static_cast<unsigned short>(sizeof program / sizeof program[0]),
                           const_cast<sock_filter *>(program) };
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) == 0)
        return true;
    if (errno == EINVAL)
        return false;
    return fail(Errc::System, errno);
}
#endif

} // namespace

Result<Confinement> confine(const Policy &policy)
{
    Confinement out;
    auto ns = enterNamespaces();
    if (!ns)
        return std::unexpected(ns.error());
    (*ns ? out.applied : out.missing).push_back("userns"); // non-dumpable again (main set it first)
    if (auto nnp = setNoNewPrivs(); !nnp)
        return std::unexpected(nnp.error());
    out.applied.push_back("nnp");
    if (auto ll = landlock(policy, out); !ll)
        return std::unexpected(ll.error());
#if defined(__sparc__)
    out.missing.push_back("mdwe:sparc64"); // the PLT is writable and executable: MDWE breaks dlopen
#else
    auto mdwe = refuseExecGain();
    if (!mdwe)
        return std::unexpected(mdwe.error());
    (*mdwe ? out.applied : out.missing).push_back("mdwe");
#endif
#ifdef BSECRET_SECCOMP_FILTER
    auto filter = installFilter();
    if (!filter)
        return std::unexpected(filter.error());
    (*filter ? out.applied : out.missing).push_back("seccomp");
#else
    out.missing.push_back("seccomp");
#endif
    return out;
}

} // namespace bsecret::core
