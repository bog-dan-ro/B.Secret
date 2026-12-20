// SPDX-License-Identifier: GPL-3.0-or-later
#include "Clean.hpp"

#include "base/Fd.hpp"

#include <charconv>
#include <cstdio>
#include <fcntl.h>
#include <optional>
#include <set>
#include <string>
#include <sys/ioctl.h>
#include <sys/pidfd.h> // see Identity.cpp: struct and constants only
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

namespace bsecret::identity {

namespace {

constexpr size_t kMaxStatus = 64 * 1024;
constexpr size_t kMaxMaps = 16 << 20;

std::optional<std::string> readAll(int dir, const char *name, size_t limit)
{
    const Fd fd(openat(dir, name, O_RDONLY | O_CLOEXEC));
    if (!fd)
        return std::nullopt;
    std::string text;
    char buf[16384];
    for (;;) {
        const ssize_t n = read(fd.get(), buf, sizeof buf);
        if (n < 0)
            return std::nullopt;
        if (n == 0)
            return text;
        if (text.size() + static_cast<size_t>(n) > limit)
            return std::nullopt;
        text.append(buf, static_cast<size_t>(n));
    }
}

// The kernel's answer to "may this process's user write path" (groups, ACLs, read-only mounts).
bool writable(const std::string &path)
{
    return faccessat(AT_FDCWD, path.c_str(), W_OK, AT_EACCESS) == 0;
}

// A directory the user cannot change: not writable now, and not the user's own (whose mode it could change).
bool steadyDirectory(const std::string &dir)
{
    struct stat st;
    return stat(dir.c_str(), &st) == 0 && st.st_uid != geteuid() && !writable(dir);
}

// The file path names is the mapped one (device, inode), root's, and neither it nor any directory above
// it is the user's to change. dirs: the directories already found steady, with every one above them.
bool systemFile(const std::string &path, unsigned major, unsigned minor, uint64_t inode, std::set<std::string> &dirs)
{
    struct stat st;
    if (stat(path.c_str(), &st) != 0 || ::major(st.st_dev) != major || ::minor(st.st_dev) != minor
        || static_cast<uint64_t>(st.st_ino) != inode || st.st_uid != 0 || writable(path))
        return false;
    for (size_t slash = path.rfind('/'); slash != std::string::npos; slash = path.rfind('/', slash - 1)) {
        const std::string dir = slash == 0 ? std::string("/") : path.substr(0, slash);
        if (dirs.contains(dir))
            return true;
        if (!steadyDirectory(dir))
            return false;
        dirs.insert(dir);
        if (slash == 0)
            break;
    }
    return true;
}

template <typename T>
bool number(std::string_view text, T &out, int base)
{
    const auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), out, base);
    return ec == std::errc() && end == text.data() + text.size();
}

// The next space-separated field of line from pos.
std::string_view field(std::string_view line, size_t &pos)
{
    while (pos < line.size() && line[pos] == ' ')
        ++pos;
    const size_t start = pos;
    while (pos < line.size() && line[pos] != ' ')
        ++pos;
    return line.substr(start, pos - start);
}

bool samePid(int pidfd, pid_t pid)
{
    pidfd_info info{};
    info.mask = PIDFD_INFO_PID;
    return ioctl(pidfd, PIDFD_GET_INFO, &info) == 0 && info.pid == static_cast<uint32_t>(pid);
}

} // namespace

std::string_view cleanName(Clean clean)
{
    switch (clean) {
    case Clean::Yes:
        return "yes";
    case Clean::NotChecked:
        return "not-checked";
    case Clean::Mapping:
        return "mapping";
    case Clean::Traced:
        return "traced";
    case Clean::Yama:
        return "yama";
    case Clean::Unreadable:
        return "unreadable";
    }
    return "?";
}

bool systemMappings(std::string_view maps)
{
    std::set<std::string> dirs;
    std::string last; // a file's mappings come one after another: check each file once
    bool anyFile = false;
    for (size_t start = 0; start < maps.size();) {
        size_t end = maps.find('\n', start);
        if (end == std::string_view::npos)
            end = maps.size();
        const std::string_view line = maps.substr(start, end - start);
        start = end + 1;
        // start-end perms offset major:minor inode [path]
        size_t pos = 0;
        field(line, pos);
        const std::string_view perms = field(line, pos);
        field(line, pos);
        const std::string_view device = field(line, pos);
        const std::string_view inodeText = field(line, pos);
        if (inodeText.empty())
            return false;
        if (perms.size() < 3 || perms[2] != 'x')
            continue;
        while (pos < line.size() && line[pos] == ' ')
            ++pos;
        const std::string_view path = line.substr(pos);
        if (path.empty() || path.front() == '[')
            continue; // anonymous: not judged (S3, choice A)
        if (path.front() != '/' || path.ends_with(" (deleted)"))
            return false; // memfd code, a deleted or replaced file
        const size_t colon = device.find(':');
        unsigned major = 0, minor = 0;
        uint64_t inode = 0;
        if (colon == std::string_view::npos || !number(device.substr(0, colon), major, 16)
            || !number(device.substr(colon + 1), minor, 16) || !number(inodeText, inode, 10))
            return false;
        anyFile = true;
        if (path == last)
            continue;
        last = path;
        if (!systemFile(last, major, minor, inode, dirs))
            return false;
    }
    return anyFile; // a live process has its executable mapped; a zombie has nothing
}

int ptraceScope()
{
    const Fd fd(open("/proc/sys/kernel/yama/ptrace_scope", O_RDONLY | O_CLOEXEC));
    char buf[16];
    const ssize_t n = fd ? read(fd.get(), buf, sizeof buf) : -1;
    std::string_view text(buf, n > 0 ? static_cast<size_t>(n) : 0);
    if (text.ends_with('\n'))
        text.remove_suffix(1);
    int scope = -1;
    return number(text, scope, 10) ? scope : -1;
}

Clean cleanCheck(int pidfd, pid_t pid)
{
    char path[32];
    std::snprintf(path, sizeof path, "/proc/%d", static_cast<int>(pid));
    const Fd dir(open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    // Opened first, then confirmed: until its process is reaped the pid is not reused (Identity.cpp).
    if (!dir || !samePid(pidfd, pid))
        return Clean::Unreadable;
    const auto status = readAll(dir.get(), "status", kMaxStatus);
    if (!status)
        return Clean::Unreadable;
    constexpr std::string_view kTracer = "\nTracerPid:\t";
    const size_t at = status->find(kTracer);
    const size_t end = at == std::string::npos ? at : status->find('\n', at + kTracer.size());
    int tracer = -1;
    if (end == std::string::npos
        || !number(std::string_view(*status).substr(at + kTracer.size(), end - at - kTracer.size()), tracer, 10))
        return Clean::Unreadable;
    if (tracer != 0)
        return Clean::Traced;
    const auto maps = readAll(dir.get(), "maps", kMaxMaps);
    if (!maps)
        return Clean::Unreadable;
    if (!systemMappings(*maps))
        return Clean::Mapping;
    if (ptraceScope() < 1)
        return Clean::Yama;
    return Clean::Yes;
}

} // namespace bsecret::identity
