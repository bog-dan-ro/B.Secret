// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace bsecret {

using Bytes = std::vector<uint8_t>;
using ByteView = std::span<const uint8_t>;

inline ByteView view(std::string_view s)
{
    return { reinterpret_cast<const uint8_t *>(s.data()), s.size() };
}

inline std::string text(ByteView b)
{
    return { reinterpret_cast<const char *>(b.data()), b.size() };
}

// Bounds-checked little-endian reader. A read past the end fails the reader for good:
// from then on every read returns 0 or an empty span and ok() is false. Check ok()
// before using anything that was read.
class Reader
{
public:
    explicit Reader(ByteView data) : m_data(data) { }

    uint8_t u8() { return static_cast<uint8_t>(read(1)); }
    uint16_t u16() { return static_cast<uint16_t>(read(2)); }
    uint32_t u32() { return static_cast<uint32_t>(read(4)); }
    uint64_t u64() { return read(8); }
    ByteView bytes(size_t n);

    // Marks the input invalid (a value the caller rejects), with the same effect as an overrun.
    void fail() { m_failed = true; }
    bool ok() const { return !m_failed; }
    bool atEnd() const { return ok() && m_pos == m_data.size(); }
    size_t remaining() const { return ok() ? m_data.size() - m_pos : 0; }
    size_t offset() const { return m_pos; }

private:
    uint64_t read(size_t n);

    ByteView m_data;
    size_t m_pos = 0;
    bool m_failed = false;
};

// Little-endian writer into a growing buffer.
class Writer
{
public:
    void u8(uint8_t v) { put(v, 1); }
    void u16(uint16_t v) { put(v, 2); }
    void u32(uint32_t v) { put(v, 4); }
    void u64(uint64_t v) { put(v, 8); }
    void bytes(ByteView data) { m_data.insert(m_data.end(), data.begin(), data.end()); }

    size_t size() const { return m_data.size(); }
    const Bytes &data() const { return m_data; }
    Bytes take() { return std::move(m_data); }

private:
    void put(uint64_t v, size_t n);

    Bytes m_data;
};

// Little-endian writer into a fixed buffer the caller owns (a SecureBuffer when the message carries a
// secret). Writing past the end fails it for good, as Reader does; check ok() before using size().
class SpanWriter
{
public:
    explicit SpanWriter(std::span<uint8_t> out) : m_out(out) { }

    void u8(uint8_t v) { put(v, 1); }
    void u16(uint16_t v) { put(v, 2); }
    void u32(uint32_t v) { put(v, 4); }
    void u64(uint64_t v) { put(v, 8); }
    void bytes(ByteView data);

    void fail() { m_failed = true; }
    bool ok() const { return !m_failed; }
    size_t size() const { return m_pos; }
    ByteView written() const { return m_out.first(m_pos); }

private:
    void put(uint64_t v, size_t n);

    std::span<uint8_t> m_out;
    size_t m_pos = 0;
    bool m_failed = false;
};

} // namespace bsecret
