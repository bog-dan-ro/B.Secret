// SPDX-License-Identifier: GPL-3.0-or-later
// Run as an unprivileged user: root's CAP_IPC_LOCK ignores RLIMIT_MEMLOCK, which hides the
// fail-closed path (that test skips itself under root).
#include "base/Fd.hpp"
#include "base/SecureArena.hpp"

#include <doctest/doctest.h>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace bsecret;

namespace {

size_t pageSize()
{
    return static_cast<size_t>(sysconf(_SC_PAGESIZE));
}

std::string readProc(const char *path)
{
    std::string text;
    text.reserve(1 << 20); // no heap growth while reading: see vmFlags()
    Fd fd(open(path, O_RDONLY | O_CLOEXEC));
    char buf[65536];
    ssize_t n;
    while (fd && (n = read(fd.get(), buf, sizeof buf)) > 0)
        text.append(buf, static_cast<size_t>(n));
    return text;
}

long statusKb(const char *key)
{
    const std::string status = readProc("/proc/self/status");
    const size_t at = status.find("\n" + std::string(key) + ":");
    return at == std::string::npos ? -1 : std::strtol(status.c_str() + at + std::strlen(key) + 2, nullptr, 10);
}

// The VmFlags of the smaps record starting at addr, or "" when smaps did not return that
// record: on 7.4-rc5 sparc64 a process reading its own smaps silently loses whole records,
// position-dependent (1 KiB and 4 KiB reads, and in this test the arena's record even with
// 64 KiB reads), so a missing record proves nothing either way.
std::string vmFlags(const void *addr)
{
    const std::string smaps = readProc("/proc/self/smaps");
    char want[40];
    std::snprintf(want, sizeof want, "\n%lx-", reinterpret_cast<unsigned long>(addr));
    const size_t entry = smaps.find(want);
    const size_t flags = entry == std::string::npos ? entry : smaps.find("VmFlags:", entry);
    if (flags == std::string::npos)
        return {};
    return " " + smaps.substr(flags + 9, smaps.find('\n', flags) - flags - 9) + " ";
}

// Runs fn in a forked child with SIGSEGV at its default action (ASan would catch it) and
// returns the wait status.
template <typename F>
int inChild(F fn)
{
    const pid_t pid = fork();
    if (pid == 0) {
        signal(SIGSEGV, SIG_DFL);
        _exit(fn());
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return status;
}

SecureArena &smallArena()
{
    static std::unique_ptr<SecureArena> arena = std::move(*SecureArena::create(64 * 1024));
    return *arena;
}

} // namespace

TEST_CASE("The arena is locked and not dumped")
{
    const long lockedBefore = statusKb("VmLck");
    SecureArena &arena = secureArena();
    REQUIRE(arena.size() == SecureArena::kDefaultSize);
    CHECK(statusKb("VmLck") - lockedBefore >= static_cast<long>(arena.size() / 1024));

    const std::string flags = vmFlags(arena.data());
    if (flags.empty()) {
        MESSAGE("smaps did not return the arena's record (7.4-rc5 sparc64 smaps bug): VmFlags not checked");
        return;
    }
    INFO("VmFlags:", flags);
    CHECK(flags.find(" lo ") != std::string::npos);
    CHECK(flags.find(" dd ") != std::string::npos);
    CHECK(flags.find(" dc ") != std::string::npos);
    CHECK(flags.find(" sl ") != std::string::npos);
}

TEST_CASE("The seal refuses unmap, remap and re-protection, guards included")
{
    auto *data = const_cast<uint8_t *>(secureArena().data());
    const size_t size = secureArena().size();
    errno = 0;
    CHECK(munmap(data, size) == -1);
    CHECK(errno == EPERM);
    errno = 0;
    CHECK(mprotect(data, size, PROT_READ) == -1);
    CHECK(errno == EPERM);
    errno = 0;
    CHECK(mprotect(data - pageSize(), pageSize(), PROT_READ | PROT_WRITE) == -1);
    CHECK(errno == EPERM);
    errno = 0;
    CHECK(mremap(data, size, 2 * size, MREMAP_MAYMOVE) == MAP_FAILED);
    CHECK(errno == EPERM);
    errno = 0;
    CHECK(mmap(data, pageSize(), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED);
    CHECK(errno == EPERM);
}

TEST_CASE("A forked child has no arena pages, and the guards fault")
{
    auto buffer = secureArena().allocate(32);
    REQUIRE(buffer);
    volatile uint8_t *inside = buffer->data();
    volatile const uint8_t *before = secureArena().data() - 1;
    volatile const uint8_t *after = secureArena().data() + secureArena().size();
    for (auto *p : { static_cast<volatile const uint8_t *>(inside), before, after }) {
        const int status = inChild([p] { return int{ *p }; });
        CHECK(WIFSIGNALED(status));
        CHECK(WTERMSIG(status) == SIGSEGV);
    }
}

TEST_CASE("mlock above RLIMIT_MEMLOCK fails closed")
{
    if (geteuid() == 0) {
        MESSAGE("skipped as root: CAP_IPC_LOCK ignores RLIMIT_MEMLOCK");
        return;
    }
    const int status = inChild([] {
        rlimit limit;
        getrlimit(RLIMIT_MEMLOCK, &limit);
        limit.rlim_cur = 64 * 1024;
        if (setrlimit(RLIMIT_MEMLOCK, &limit) != 0)
            return 10;
        auto big = SecureArena::create(SecureArena::kDefaultSize);
        if (big)
            return 11;
        if (big.error().code != Errc::System || (big.error().detail != ENOMEM && big.error().detail != EPERM))
            return 12;
        // Under the limit it works: the limit, not something else, refused the big one.
        return SecureArena::create(32 * 1024) ? 0 : 13;
    });
    CHECK(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 0);
}

TEST_CASE("Slots: zeroed, contiguous, wiped on release, first fit")
{
    SecureArena &arena = smallArena();
    const size_t slots = arena.size() / SecureArena::kSlotSize;
    REQUIRE(arena.freeSlots() == slots);
    {
        auto a = arena.allocate(SecureArena::kSlotSize);
        auto b = arena.allocate(SecureArena::kSlotSize + 1);
        REQUIRE(a);
        REQUIRE(b);
        CHECK(arena.freeSlots() == slots - 3);
        CHECK(b->data() == a->data() + SecureArena::kSlotSize);
        CHECK(std::all_of(b->data(), b->data() + b->size(), [](uint8_t v) { return v == 0; }));
        std::memset(b->data(), 0xA5, b->size());
        const uint8_t *where = b->data();
        b->reset();
        CHECK(std::all_of(where, where + 2 * SecureArena::kSlotSize, [](uint8_t v) { return v == 0; }));
        CHECK(arena.freeSlots() == slots - 1);
        auto c = arena.allocate(10);
        REQUIRE(c);
        CHECK(c->data() == where);
    }
    CHECK(arena.freeSlots() == slots);
}

TEST_CASE("Slots: exhaustion and fragmentation")
{
    SecureArena &arena = smallArena();
    const size_t slots = arena.size() / SecureArena::kSlotSize;
    std::vector<SecureBuffer> all;
    for (size_t i = 0; i < slots; ++i) {
        auto b = arena.allocate(1);
        REQUIRE(b);
        all.push_back(std::move(*b));
    }
    auto none = arena.allocate(1);
    REQUIRE_FALSE(none);
    CHECK(none.error().code == Errc::ArenaFull);
    all[5].reset();
    all[7].reset();
    CHECK_FALSE(arena.allocate(2 * SecureArena::kSlotSize)); // two free slots, not adjacent
    all[6].reset();
    CHECK(arena.allocate(3 * SecureArena::kSlotSize));
    CHECK_FALSE(arena.allocate(arena.size() + 1));
}

TEST_CASE("SecureBuffer: move transfers ownership, shrink wipes the tail")
{
    SecureArena &arena = smallArena();
    auto a = arena.allocate(16);
    REQUIRE(a);
    std::memset(a->data(), 0x5A, 16);
    SecureBuffer b = std::move(*a);
    CHECK(a->data() == nullptr);
    CHECK(b.size() == 16);
    b.shrink(4);
    CHECK(b.size() == 4);
    CHECK(b.data()[3] == 0x5A);
    CHECK(b.data()[4] == 0);
    CHECK(b.data()[15] == 0);
}
