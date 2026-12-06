// SPDX-License-Identifier: GPL-3.0-or-later
#include "SecureArena.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <utility>

namespace bsecret {

void wipe(std::span<uint8_t> bytes)
{
    if (!bytes.empty())
        explicit_bzero(bytes.data(), bytes.size());
}

SecureBuffer::SecureBuffer(SecureBuffer &&other) noexcept
    : m_arena(std::exchange(other.m_arena, nullptr)),
      m_data(std::exchange(other.m_data, nullptr)),
      m_size(std::exchange(other.m_size, 0)),
      m_capacity(std::exchange(other.m_capacity, 0))
{
}

SecureBuffer &SecureBuffer::operator=(SecureBuffer &&other) noexcept
{
    if (this != &other) {
        reset();
        m_arena = std::exchange(other.m_arena, nullptr);
        m_data = std::exchange(other.m_data, nullptr);
        m_size = std::exchange(other.m_size, 0);
        m_capacity = std::exchange(other.m_capacity, 0);
    }
    return *this;
}

void SecureBuffer::shrink(size_t n)
{
    if (n >= m_size)
        return;
    wipe(span().subspan(n));
    m_size = n;
}

void SecureBuffer::reset()
{
    if (m_arena)
        m_arena->release(m_data, m_capacity);
    m_arena = nullptr;
    m_data = nullptr;
    m_size = m_capacity = 0;
}

Result<std::unique_ptr<SecureArena>> SecureArena::create(size_t size)
{
    const auto page = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    const size_t data = (std::max<size_t>(size, 1) + page - 1) / page * page;
    const size_t total = data + 2 * page;
    void *base = mmap(nullptr, total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED)
        return fail(Errc::System, errno);
    auto *p = static_cast<uint8_t *>(base) + page;
    auto undo = [&](int error) {
        munmap(base, total);
        return fail(Errc::System, error);
    };
    if (mprotect(p, data, PROT_READ | PROT_WRITE) != 0)
        return undo(errno);
    // The raw syscall: sanitizer runtimes replace mlock() with a no-op that reports success, and
    // the lock must not depend on what a library interposes.
    if (syscall(SYS_mlock, p, data) != 0)
        return undo(errno);
    if (madvise(p, data, MADV_DONTDUMP) != 0)
        return undo(errno);
    if (madvise(p, data, MADV_DONTFORK) != 0)
        return undo(errno);
    if (mseal(base, total, 0) != 0)
        return undo(errno);
    return std::unique_ptr<SecureArena>(new SecureArena(p, data));
}

SecureArena::~SecureArena()
{
    wipe({ m_data, m_size });
}

Result<SecureBuffer> SecureArena::allocate(size_t n)
{
    const size_t need = (std::max<size_t>(n, 1) + kSlotSize - 1) / kSlotSize;
    size_t run = 0;
    for (size_t i = 0; i < m_used.size(); ++i) {
        run = m_used[i] ? 0 : run + 1;
        if (run == need) {
            const size_t first = i + 1 - need;
            for (size_t j = first; j <= i; ++j)
                m_used[j] = true;
            return SecureBuffer(this, m_data + first * kSlotSize, n);
        }
    }
    return fail(Errc::ArenaFull);
}

void SecureArena::release(uint8_t *p, size_t n)
{
    const size_t first = static_cast<size_t>(p - m_data) / kSlotSize;
    const size_t count = (std::max<size_t>(n, 1) + kSlotSize - 1) / kSlotSize;
    wipe({ p, count * kSlotSize });
    for (size_t j = first; j < first + count; ++j)
        m_used[j] = false;
}

size_t SecureArena::freeSlots() const
{
    size_t n = 0;
    for (bool used : m_used)
        n += used ? 0 : 1;
    return n;
}

SecureArena &secureArena()
{
    static SecureArena *const arena = [] {
        auto created = SecureArena::create();
        if (!created) {
            std::fprintf(stderr, "bsecret: cannot create the secure arena: %s\n",
                         std::strerror(static_cast<int>(created.error().detail)));
            std::abort();
        }
        return created->release();
    }();
    return *arena;
}

} // namespace bsecret
