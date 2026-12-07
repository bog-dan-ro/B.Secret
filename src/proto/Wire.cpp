// SPDX-License-Identifier: LGPL-3.0-or-later
#include "Wire.hpp"

#include <algorithm>

namespace bsecret::proto::wire {

namespace {

std::string_view chars(ByteView b)
{
    return { reinterpret_cast<const char *>(b.data()), b.size() };
}

} // namespace

Result<Header> readHeader(Reader &in)
{
    Header h;
    h.type = in.u16();
    const uint16_t flags = in.u16();
    h.id = in.u32();
    if (!in.ok() || flags != 0)
        return fail(Errc::Malformed);
    return h;
}

void writeHeader(SpanWriter &out, uint16_t type, uint32_t id)
{
    out.u16(type);
    out.u16(0);
    out.u32(id);
}

Result<ReplyStatus> readStatus(Reader &in)
{
    const uint8_t code = in.u8();
    const auto detail = static_cast<int32_t>(in.u32());
    if (!in.ok() || code > static_cast<uint8_t>(kLastErrc) || (code == 0 && detail != 0))
        return fail(Errc::Malformed);
    if (code == 0)
        return ReplyStatus{};
    return ReplyStatus{ Error{ static_cast<Errc>(code), detail } };
}

void writeStatus(SpanWriter &out, const ReplyStatus &status)
{
    out.u8(status ? static_cast<uint8_t>(status->code) : 0);
    // The wire carries 32 bits; every detail the code produces (errno, tries, TSS2_RC) fits.
    out.u32(status ? static_cast<uint32_t>(status->detail) : 0);
}

std::string_view str8(Reader &in)
{
    return chars(in.bytes(in.u8()));
}

std::string_view str16(Reader &in)
{
    return chars(in.bytes(in.u16()));
}

void str8(SpanWriter &out, std::string_view s)
{
    if (s.size() > 0xff)
        return out.fail();
    out.u8(static_cast<uint8_t>(s.size()));
    out.bytes(view(s));
}

void str16(SpanWriter &out, std::string_view s)
{
    if (s.size() > 0xffff)
        return out.fail();
    out.u16(static_cast<uint16_t>(s.size()));
    out.bytes(view(s));
}

Attributes attributes(Reader &in)
{
    Attributes a;
    const uint16_t count = in.u16();
    // Each attribute takes at least 3 bytes: a count beyond what is left is malformed, not a reason
    // to reserve memory.
    if (count > in.remaining() / 3) {
        in.fail();
        return a;
    }
    for (uint16_t i = 0; i < count && in.ok(); ++i) {
        const std::string_view name = str8(in);
        a.push_back({ name, str16(in) });
    }
    return a;
}

void attributes(SpanWriter &out, const Attributes &a)
{
    if (a.size() > 0xffff)
        return out.fail();
    out.u16(static_cast<uint16_t>(a.size()));
    for (const Attribute &attribute : a) {
        str8(out, attribute.name);
        str16(out, attribute.value);
    }
}

SecretId secretId(Reader &in)
{
    SecretId id{};
    const ByteView b = in.bytes(id.size());
    std::copy(b.begin(), b.end(), id.begin());
    return id;
}

ByteView blob32(Reader &in, size_t max)
{
    const uint32_t n = in.u32();
    if (n > max) {
        in.fail();
        return {};
    }
    return in.bytes(n);
}

void blob32(SpanWriter &out, ByteView b, size_t max)
{
    if (b.size() > max)
        return out.fail();
    out.u32(static_cast<uint32_t>(b.size()));
    out.bytes(b);
}

Result<ByteView> finish(const SpanWriter &out, size_t max)
{
    if (!out.ok() || out.size() > max)
        return fail(Errc::TooLarge);
    return out.written();
}

Result<void> end(const Reader &in)
{
    if (!in.atEnd())
        return fail(Errc::Malformed);
    return {};
}

} // namespace bsecret::proto::wire
