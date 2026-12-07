// SPDX-License-Identifier: GPL-3.0-or-later
#include "VaultFile.hpp"

#include "Vault.hpp"

#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace bsecret::vault {

Result<Fd> lockVault(const std::string &dir)
{
    // Every missing component 0700, as the XDG base directory spec asks of a missing $XDG_DATA_HOME: a
    // fresh account may not have ~/.local/share yet. Existing directories keep their mode.
    for (size_t slash = dir.find('/', 1); slash != std::string::npos; slash = dir.find('/', slash + 1)) {
        if (mkdir(dir.substr(0, slash).c_str(), 0700) != 0 && errno != EEXIST)
            return fail(Errc::System, errno);
    }
    if (mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST)
        return fail(Errc::System, errno);
    Fd fd(open((dir + "/vault.lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (!fd)
        return fail(Errc::System, errno);
    if (flock(fd.get(), LOCK_EX | LOCK_NB) != 0)
        return errno == EWOULDBLOCK ? fail(Errc::Busy) : fail(Errc::System, errno);
    return fd;
}

Result<Bytes> readVaultFile(const std::string &dir)
{
    Fd fd(open((dir + "/vault").c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (!fd)
        return errno == ENOENT ? fail(Errc::NotFound) : fail(Errc::System, errno);
    struct stat st;
    if (fstat(fd.get(), &st) != 0)
        return fail(Errc::System, errno);
    if (!S_ISREG(st.st_mode))
        return fail(Errc::Malformed);
    if (static_cast<uint64_t>(st.st_size) > kMaxFileBytes)
        return fail(Errc::TooLarge);
    Bytes data(static_cast<size_t>(st.st_size));
    size_t have = 0;
    while (have < data.size()) {
        const ssize_t n = read(fd.get(), data.data() + have, data.size() - have);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return fail(Errc::System, errno);
        if (n == 0)
            return fail(Errc::Malformed); // shrank while being read
        have += static_cast<size_t>(n);
    }
    return data;
}

Result<void> writeVaultFile(const std::string &dir, ByteView bytes)
{
    std::string tmp = dir + "/vault.tmp-XXXXXX";
    Fd fd(mkostemp(tmp.data(), O_CLOEXEC));
    if (!fd)
        return fail(Errc::System, errno);
    auto abandon = [&](int error) {
        unlink(tmp.c_str());
        return fail(Errc::System, error);
    };
    for (size_t done = 0; done < bytes.size();) {
        const ssize_t n = write(fd.get(), bytes.data() + done, bytes.size() - done);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return abandon(errno);
        done += static_cast<size_t>(n);
    }
    if (fsync(fd.get()) != 0 || close(fd.release()) != 0)
        return abandon(errno);
    if (rename(tmp.c_str(), (dir + "/vault").c_str()) != 0)
        return abandon(errno);
    Fd dirFd(open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (!dirFd || fsync(dirFd.get()) != 0)
        return fail(Errc::System, errno);
    return {};
}

} // namespace bsecret::vault
