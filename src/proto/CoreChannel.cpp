// SPDX-License-Identifier: GPL-3.0-or-later
#include "CoreChannel.hpp"

namespace bsecret::proto {

namespace {

// The inner message is the rest of the packet.
ByteView rest(Reader &in)
{
    const size_t n = in.remaining();
    if (n < 1 || n > kMaxMessage) {
        in.fail();
        return {};
    }
    return in.bytes(n);
}

void ancestor(SpanWriter &out, const Ancestor &a)
{
    if (a.exe.size() > kMaxExe || a.name.size() > kMaxProcessName)
        return out.fail();
    wire::str16(out, a.exe);
    wire::str8(out, a.name);
}

Ancestor ancestor(Reader &in)
{
    Ancestor a{ wire::str16(in), wire::str8(in) };
    if (a.exe.size() > kMaxExe || a.name.size() > kMaxProcessName)
        in.fail();
    return a;
}

Result<Header> header(Reader &in, uint16_t type, size_t size, size_t max)
{
    if (size > max)
        return fail(Errc::TooLarge);
    auto h = wire::readHeader(in);
    if (h && h->type != type)
        return fail(Errc::Malformed);
    return h;
}

} // namespace

Result<ByteView> encodeForward(std::span<uint8_t> out, const Forward &f)
{
    const Peer &p = f.peer;
    if (p.owner.empty() || p.owner.size() > 0xff || p.exe.empty() || p.exe.size() > kMaxExe || f.message.empty()
        || f.message.size() > kMaxMessage)
        return fail(Errc::TooLarge);
    SpanWriter w(out);
    wire::writeHeader(w, kForward, f.conn);
    w.u8(static_cast<uint8_t>(p.owner.size()));
    w.bytes(p.owner);
    wire::str16(w, p.exe);
    w.u32(p.pid);
    w.u32(p.uid);
    w.u64(p.cgroupId);
    w.u64(p.inode);
    if (p.sso > identity::kLastClean)
        w.fail();
    w.u8(static_cast<uint8_t>(p.sso));
    ancestor(w, p.parent);
    ancestor(w, p.grandparent);
    w.bytes(f.message);
    return wire::finish(w, kMaxCoreMessage);
}

Result<Forward> decodeForward(ByteView message)
{
    Reader in(message);
    auto h = header(in, kForward, message.size(), kMaxCoreMessage);
    if (!h)
        return std::unexpected(h.error());
    Forward f;
    f.conn = h->id;
    f.peer.owner = in.bytes(in.u8());
    f.peer.exe = wire::str16(in);
    f.peer.pid = in.u32();
    f.peer.uid = in.u32();
    f.peer.cgroupId = in.u64();
    f.peer.inode = in.u64();
    const uint8_t sso = in.u8();
    f.peer.sso = static_cast<identity::Clean>(sso);
    f.peer.parent = ancestor(in);
    f.peer.grandparent = ancestor(in);
    if (f.peer.owner.empty() || f.peer.exe.empty() || f.peer.exe.size() > kMaxExe
        || sso > static_cast<uint8_t>(identity::kLastClean))
        in.fail();
    f.message = rest(in);
    if (auto ended = wire::end(in); !ended)
        return std::unexpected(ended.error());
    return f;
}

Result<ByteView> encodeBack(std::span<uint8_t> out, const Back &b)
{
    if (b.message.empty() || b.message.size() > kMaxMessage)
        return fail(Errc::TooLarge);
    SpanWriter w(out);
    wire::writeHeader(w, kBack, b.conn);
    w.bytes(b.message);
    return wire::finish(w, kHeaderSize + kMaxMessage);
}

Result<Back> decodeBack(ByteView message)
{
    Reader in(message);
    auto h = header(in, kBack, message.size(), kHeaderSize + kMaxMessage);
    if (!h)
        return std::unexpected(h.error());
    Back b{ h->id, rest(in) };
    if (auto ended = wire::end(in); !ended)
        return std::unexpected(ended.error());
    return b;
}

} // namespace bsecret::proto
