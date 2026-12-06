// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "Error.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

namespace bsecret {

class SecureArena;

// Move-only handle to zero-initialised bytes inside a SecureArena. Wiped and returned to the
// arena on destruction. The only place plaintext secrets and keys may live.
class SecureBuffer
{
public:
    SecureBuffer() = default;
    SecureBuffer(SecureBuffer &&other) noexcept;
    SecureBuffer &operator=(SecureBuffer &&other) noexcept;
    SecureBuffer(const SecureBuffer &) = delete;
    SecureBuffer &operator=(const SecureBuffer &) = delete;
    ~SecureBuffer() { reset(); }

    uint8_t *data() { return m_data; }
    const uint8_t *data() const { return m_data; }
    size_t size() const { return m_size; }
    std::span<uint8_t> span() { return { m_data, m_size }; }
    std::span<const uint8_t> span() const { return { m_data, m_size }; }

    // Wipes the bytes after n and makes n the size; the slots stay allocated.
    void shrink(size_t n);
    void reset();

private:
    friend class SecureArena;
    SecureBuffer(SecureArena *arena, uint8_t *data, size_t size)
        : m_arena(arena), m_data(data), m_size(size), m_capacity(size)
    {
    }

    SecureArena *m_arena = nullptr;
    uint8_t *m_data = nullptr;
    size_t m_size = 0;
    size_t m_capacity = 0;
};

// One mapping: guard page | data pages | guard page. The data pages are mlocked and marked
// MADV_DONTDUMP and MADV_DONTFORK, then the whole mapping is sealed (mseal): it can never be
// unmapped, remapped or re-protected, so it lives until the process exits.
// Allocation is in fixed 64-byte slots, first fit; freed slots are wiped. Not thread-safe.
class SecureArena
{
public:
    static constexpr size_t kDefaultSize = 1 << 20;
    static constexpr size_t kSlotSize = 64;

    // Any failure (mlock above RLIMIT_MEMLOCK included) unmaps what was mapped and returns the
    // error: a process that cannot lock its secrets must not run.
    static Result<std::unique_ptr<SecureArena>> create(size_t size = kDefaultSize);

    SecureArena(const SecureArena &) = delete;
    SecureArena &operator=(const SecureArena &) = delete;
    ~SecureArena();

    // n bytes (n >= 1), zeroed, contiguous.
    Result<SecureBuffer> allocate(size_t n);

    // The data pages, for inspection by tests.
    const uint8_t *data() const { return m_data; }
    size_t size() const { return m_size; }
    size_t freeSlots() const;

private:
    friend class SecureBuffer;
    SecureArena(uint8_t *data, size_t size) : m_data(data), m_size(size), m_used(size / kSlotSize) { }
    void release(uint8_t *p, size_t n);

    uint8_t *m_data;
    size_t m_size;
    std::vector<bool> m_used;
};

// The process's arena (kDefaultSize), created on first use and never destroyed. If it cannot be
// created the process aborts (fail closed): call it at the start of main() so that happens there.
SecureArena &secureArena();

// Overwrites memory in a way the compiler may not remove.
void wipe(std::span<uint8_t> bytes);

} // namespace bsecret
