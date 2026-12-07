// SPDX-License-Identifier: LGPL-3.0-or-later
#include "Bytes.hpp"

#include <algorithm>

namespace bsecret {

ByteView Reader::bytes(size_t n)
{
    if (m_failed || n > m_data.size() - m_pos) {
        m_failed = true;
        return {};
    }
    ByteView out = m_data.subspan(m_pos, n);
    m_pos += n;
    return out;
}

uint64_t Reader::read(size_t n)
{
    uint64_t v = 0;
    ByteView b = bytes(n);
    for (size_t i = 0; i < b.size(); ++i)
        v |= uint64_t{ b[i] } << (8 * i);
    return v;
}

void Writer::put(uint64_t v, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        m_data.push_back(static_cast<uint8_t>(v >> (8 * i)));
}

void SpanWriter::bytes(ByteView data)
{
    if (m_failed || data.size() > m_out.size() - m_pos) {
        m_failed = true;
        return;
    }
    std::copy(data.begin(), data.end(), m_out.begin() + static_cast<std::ptrdiff_t>(m_pos));
    m_pos += data.size();
}

void SpanWriter::put(uint64_t v, size_t n)
{
    uint8_t b[8];
    for (size_t i = 0; i < n; ++i)
        b[i] = static_cast<uint8_t>(v >> (8 * i));
    bytes({ b, n });
}

} // namespace bsecret
