// SPDX-License-Identifier: GPL-3.0-or-later
#include "Native.hpp"

#include <algorithm>

namespace bsecret::proto {

namespace {

template <typename... F>
struct Overload : F...
{
    using F::operator()...;
};

void id(SpanWriter &out, const SecretId &id)
{
    out.bytes(id);
}

// u16 length || bytes, at most max bytes.
void blob16(SpanWriter &out, ByteView b, size_t max)
{
    if (b.size() > max || b.size() > 0xffff)
        return out.fail();
    out.u16(static_cast<uint16_t>(b.size()));
    out.bytes(b);
}
ByteView blob16(Reader &in, size_t max)
{
    const uint16_t n = in.u16();
    if (n > max)
        in.fail();
    return in.bytes(n);
}

void body(SpanWriter &, const StatusRequest &) { }
void body(SpanWriter &, const SshIdentitiesRequest &) { }
void body(SpanWriter &out, const SshSignRequest &r)
{
    if (r.sessionId.size() > kMaxSshSessionId || r.knownHosts.size() > kMaxKnownHosts)
        return out.fail();
    blob16(out, r.key, kMaxSshBlob);
    blob16(out, r.data, kMaxSshData);
    out.u32(r.flags);
    blob16(out, r.hostKey, kMaxSshBlob);
    out.u8(static_cast<uint8_t>(r.sessionId.size()));
    out.bytes(r.sessionId);
    blob16(out, r.bindSignature, kMaxSshBlob);
    wire::str8(out, r.destination);
    out.u8(static_cast<uint8_t>(r.knownHosts.size()));
    for (std::string_view field : r.knownHosts) {
        if (field.size() > kMaxKnownHostsField)
            return out.fail();
        wire::str16(out, field);
    }
}
void body(SpanWriter &, const LockRequest &) { }
void body(SpanWriter &out, const SsoRequest &r)
{
    out.u8(r.on ? 1 : 0);
}
void body(SpanWriter &, const UnlockRequest &) { }
void body(SpanWriter &out, const AskRequest &r)
{
    if (static_cast<uint8_t>(r.kind) < 1 || static_cast<uint8_t>(r.kind) > kLastAskKind
        || r.description.size() > kMaxAskText)
        return out.fail();
    out.u8(static_cast<uint8_t>(r.kind));
    wire::str8(out, r.title);
    wire::str16(out, r.description);
    wire::str8(out, r.prompt);
    wire::str8(out, r.ok);
    wire::str8(out, r.cancel);
    wire::str8(out, r.reported);
}
void body(SpanWriter &out, const ItemRequest &r)
{
    id(out, r.id);
}
constexpr uint8_t kUpdateAll = kUpdateLabel | kUpdateAttributes | kUpdateValue;
void body(SpanWriter &out, const UpdateRequest &r)
{
    id(out, r.id);
    if (r.mask == 0 || (r.mask & ~kUpdateAll))
        return out.fail();
    out.u8(r.mask);
    if (r.mask & kUpdateLabel)
        wire::str16(out, r.label);
    if (r.mask & kUpdateAttributes)
        wire::attributes(out, r.attributes);
    if (r.mask & kUpdateValue) {
        wire::str8(out, r.contentType);
        wire::blob32(out, r.value, kMaxValue);
    }
}
void body(SpanWriter &out, const GetRequest &r)
{
    id(out, r.id);
}
void body(SpanWriter &out, const DeleteRequest &r)
{
    id(out, r.id);
}
void body(SpanWriter &out, const StoreRequest &r)
{
    out.u8(r.replace ? 1 : 0);
    wire::str8(out, r.collection);
    wire::str16(out, r.label);
    wire::attributes(out, r.attributes);
    wire::str8(out, r.contentType);
    wire::blob32(out, r.value, kMaxValue);
}
void body(SpanWriter &out, const SearchRequest &r)
{
    wire::str8(out, r.collection);
    wire::attributes(out, r.attributes);
}
void body(SpanWriter &out, const HmacRequest &r)
{
    id(out, r.id);
    wire::blob32(out, r.data, kMaxValue);
}
void body(SpanWriter &out, const EnrolRequest &r)
{
    if (r.recipients.empty() || r.recipients.size() > kMaxEnrol)
        return out.fail();
    out.u8(static_cast<uint8_t>(r.recipients.size()));
    for (const WantedRecipient &w : r.recipients) {
        out.u16(w.type);
        if (w.type == kCustodyPiv) {
            if (w.label.size() > kMaxCustodyLabel)
                return out.fail();
            out.u8(w.slot);
            wire::str8(out, w.label);
        } else if (w.type != kCustodyTpm && w.type != kCustodyPassphrase && w.type != kCustodyRecovery) {
            return out.fail();
        }
    }
}
void body(SpanWriter &out, const DeriveRequest &r)
{
    id(out, r.id);
    if (r.info.size() > 0xffff || r.length < 1 || r.length > kMaxDerived)
        return out.fail();
    out.u16(static_cast<uint16_t>(r.info.size()));
    out.bytes(r.info);
    out.u8(r.length);
}

Result<Request> readRequest(Op op, Reader &in)
{
    switch (op) {
    case Op::Status:
        return StatusRequest{};
    case Op::Lock:
        return LockRequest{};
    case Op::Unlock:
        return UnlockRequest{};
    case Op::SshIdentities:
        return SshIdentitiesRequest{};
    case Op::Sso: {
        const uint8_t on = in.u8();
        if (on > 1)
            in.fail();
        return SsoRequest{ on == 1 };
    }
    case Op::SshSign: {
        SshSignRequest r;
        r.key = blob16(in, kMaxSshBlob);
        r.data = blob16(in, kMaxSshData);
        r.flags = in.u32();
        r.hostKey = blob16(in, kMaxSshBlob);
        const uint8_t sessionId = in.u8();
        if (sessionId > kMaxSshSessionId)
            in.fail();
        r.sessionId = in.bytes(sessionId);
        r.bindSignature = blob16(in, kMaxSshBlob);
        r.destination = wire::str8(in);
        const uint8_t count = in.u8();
        if (count > kMaxKnownHosts)
            in.fail();
        for (uint8_t i = 0; i < count && in.ok(); ++i) {
            r.knownHosts.push_back(wire::str16(in));
            if (r.knownHosts.back().size() > kMaxKnownHostsField)
                in.fail();
        }
        return r;
    }
    case Op::Ask: {
        AskRequest r;
        const uint8_t kind = in.u8();
        r.kind = static_cast<AskKind>(kind);
        r.title = wire::str8(in);
        r.description = wire::str16(in);
        r.prompt = wire::str8(in);
        r.ok = wire::str8(in);
        r.cancel = wire::str8(in);
        r.reported = wire::str8(in);
        if (kind < 1 || kind > kLastAskKind || r.description.size() > kMaxAskText)
            in.fail();
        return r;
    }
    case Op::Item:
        return ItemRequest{ wire::secretId(in) };
    case Op::Update: {
        UpdateRequest r;
        r.id = wire::secretId(in);
        r.mask = in.u8();
        if (r.mask == 0 || (r.mask & ~kUpdateAll))
            in.fail();
        if (r.mask & kUpdateLabel)
            r.label = wire::str16(in);
        if (r.mask & kUpdateAttributes)
            r.attributes = wire::attributes(in);
        if (r.mask & kUpdateValue) {
            r.contentType = wire::str8(in);
            r.value = wire::blob32(in, kMaxValue);
        }
        return r;
    }
    case Op::Get:
        return GetRequest{ wire::secretId(in) };
    case Op::Delete:
        return DeleteRequest{ wire::secretId(in) };
    case Op::Store: {
        StoreRequest r;
        const uint8_t replace = in.u8();
        r.replace = replace == 1;
        r.collection = wire::str8(in);
        r.label = wire::str16(in);
        r.attributes = wire::attributes(in);
        r.contentType = wire::str8(in);
        r.value = wire::blob32(in, kMaxValue);
        if (replace > 1)
            in.fail();
        return r;
    }
    case Op::Search: {
        SearchRequest r;
        r.collection = wire::str8(in);
        r.attributes = wire::attributes(in);
        return r;
    }
    case Op::Hmac: {
        HmacRequest r;
        r.id = wire::secretId(in);
        r.data = wire::blob32(in, kMaxValue);
        return r;
    }
    case Op::Enrol: {
        EnrolRequest r;
        const uint8_t count = in.u8();
        if (count < 1 || count > kMaxEnrol)
            in.fail();
        for (uint8_t i = 0; i < count && in.ok(); ++i) {
            WantedRecipient w;
            w.type = in.u16();
            if (w.type == kCustodyPiv) {
                w.slot = in.u8();
                w.label = wire::str8(in);
                if (w.label.size() > kMaxCustodyLabel)
                    in.fail();
            } else if (w.type != kCustodyTpm && w.type != kCustodyPassphrase && w.type != kCustodyRecovery) {
                in.fail();
            }
            r.recipients.push_back(w);
        }
        return r;
    }
    case Op::Derive: {
        DeriveRequest r;
        r.id = wire::secretId(in);
        r.info = in.bytes(in.u16());
        r.length = in.u8();
        if (r.length < 1 || r.length > kMaxDerived)
            in.fail();
        return r;
    }
    }
    return fail(Errc::Unsupported);
}

void itemInfo(SpanWriter &out, const ItemInfo &i)
{
    id(out, i.id);
    wire::str8(out, i.collection);
    wire::str16(out, i.label);
    wire::attributes(out, i.attributes);
    wire::str8(out, i.contentType);
    out.u64(i.created);
    out.u64(i.modified);
}

ItemInfo itemInfo(Reader &in)
{
    ItemInfo i;
    i.id = wire::secretId(in);
    i.collection = wire::str8(in);
    i.label = wire::str16(in);
    i.attributes = wire::attributes(in);
    i.contentType = wire::str8(in);
    i.created = in.u64();
    i.modified = in.u64();
    return i;
}

// Whether body is what op answers with.
bool answers(Op op, const ReplyBody &body)
{
    switch (op) {
    case Op::Status:
        return std::holds_alternative<StatusReply>(body);
    case Op::Store:
        return std::holds_alternative<StoreReply>(body);
    case Op::Search:
        return std::holds_alternative<SearchReply>(body);
    case Op::Get:
        return std::holds_alternative<GetReply>(body);
    case Op::Hmac:
        return std::holds_alternative<HmacReply>(body);
    case Op::Derive:
        return std::holds_alternative<DeriveReply>(body);
    case Op::Item:
        return std::holds_alternative<ItemReply>(body);
    case Op::Ask:
        return std::holds_alternative<AskReply>(body);
    case Op::SshIdentities:
        return std::holds_alternative<SshIdentitiesReply>(body);
    case Op::SshSign:
        return std::holds_alternative<SshSignReply>(body);
    case Op::Delete:
    case Op::Lock:
    case Op::Enrol:
    case Op::Update:
    case Op::Unlock:
    case Op::Sso:
        return std::holds_alternative<EmptyReply>(body);
    }
    return false;
}

void replyBody(SpanWriter &out, const ReplyBody &body)
{
    std::visit(Overload{
                       [&](const StatusReply &r) {
                           out.u8(r.locked ? 1 : 0);
                           if (r.custodies.size() > 0xff)
                               return out.fail();
                           out.u8(static_cast<uint8_t>(r.custodies.size()));
                           for (uint16_t type : r.custodies)
                               out.u16(type);
                           out.u8(r.sso ? 1 : 0);
                       },
                       [&](const StoreReply &r) { id(out, r.id); },
                       [&](const SearchReply &r) {
                           if (r.items.size() > 0xffff)
                               return out.fail();
                           out.u16(static_cast<uint16_t>(r.items.size()));
                           for (const ItemInfo &i : r.items)
                               itemInfo(out, i);
                       },
                       [&](const GetReply &r) { wire::blob32(out, r.value, kMaxValue); },
                       [&](const HmacReply &r) { out.bytes(r.mac); },
                       [&](const DeriveReply &r) {
                           if (r.key.empty() || r.key.size() > kMaxDerived)
                               return out.fail();
                           out.u8(static_cast<uint8_t>(r.key.size()));
                           out.bytes(r.key);
                       },
                       [&](const EmptyReply &) {},
                       [&](const ItemReply &r) { itemInfo(out, r.item); },
                       [&](const AskReply &r) {
                           // The value may be a secret: written as bytes, never through a string.
                           if ((!r.yes && !r.value.empty()) || r.value.size() > kMaxAskAnswer)
                               return out.fail();
                           out.u8(r.yes ? 1 : 0);
                           out.u8(static_cast<uint8_t>(r.value.size()));
                           out.bytes(r.value);
                       },
                       [&](const SshIdentitiesReply &r) {
                           if (r.keys.size() > kMaxSshKeys)
                               return out.fail();
                           out.u8(static_cast<uint8_t>(r.keys.size()));
                           for (const SshKey &k : r.keys) {
                               blob16(out, k.blob, kMaxSshBlob);
                               wire::str8(out, k.comment);
                           }
                       },
                       [&](const SshSignReply &r) { blob16(out, r.signature, kMaxSshBlob); },
               },
               body);
}

ReplyBody readReplyBody(Op op, Reader &in)
{
    switch (op) {
    case Op::Status: {
        StatusReply r;
        const uint8_t locked = in.u8();
        r.locked = locked != 0;
        const uint8_t count = in.u8();
        for (uint8_t i = 0; i < count && in.ok(); ++i)
            r.custodies.push_back(in.u16());
        const uint8_t sso = in.u8();
        r.sso = sso == 1;
        if (locked > 1 || sso > 1)
            in.fail();
        return r;
    }
    case Op::Store:
        return StoreReply{ wire::secretId(in) };
    case Op::Search: {
        SearchReply r;
        const uint16_t count = in.u16();
        if (count > in.remaining() / (16 + 1 + 2 + 2 + 1 + 16)) { // the smallest item
            in.fail();
            return r;
        }
        for (uint16_t i = 0; i < count && in.ok(); ++i)
            r.items.push_back(itemInfo(in));
        return r;
    }
    case Op::Get:
        return GetReply{ wire::blob32(in, kMaxValue) };
    case Op::Hmac: {
        HmacReply r;
        const ByteView mac = in.bytes(kMacSize);
        std::copy(mac.begin(), mac.end(), r.mac.begin());
        return r;
    }
    case Op::Derive: {
        const uint8_t n = in.u8();
        if (n < 1 || n > kMaxDerived)
            in.fail();
        return DeriveReply{ in.bytes(n) };
    }
    case Op::Item:
        return ItemReply{ itemInfo(in) };
    case Op::Ask: {
        const uint8_t yes = in.u8();
        const ByteView value = in.bytes(in.u8());
        if (yes > 1 || (yes == 0 && !value.empty()))
            in.fail();
        return AskReply{ yes == 1, value };
    }
    case Op::SshIdentities: {
        SshIdentitiesReply r;
        const uint8_t count = in.u8();
        if (count > kMaxSshKeys)
            in.fail();
        for (uint8_t i = 0; i < count && in.ok(); ++i) {
            SshKey k;
            k.blob = blob16(in, kMaxSshBlob);
            k.comment = wire::str8(in);
            r.keys.push_back(k);
        }
        return r;
    }
    case Op::SshSign:
        return SshSignReply{ blob16(in, kMaxSshBlob) };
    case Op::Delete:
    case Op::Lock:
    case Op::Enrol:
    case Op::Update:
    case Op::Unlock:
    case Op::Sso:
        return EmptyReply{};
    }
    in.fail();
    return EmptyReply{};
}

bool knownOp(uint16_t type)
{
    return type >= static_cast<uint16_t>(Op::Status) && type <= static_cast<uint16_t>(Op::Sso);
}

} // namespace

// The Request alternatives follow the Op numbering.
static_assert(std::variant_size_v<Request> == static_cast<size_t>(Op::Sso));
static_assert(std::is_same_v<std::variant_alternative_t<static_cast<size_t>(Op::Get) - 1, Request>, GetRequest>);
static_assert(std::is_same_v<std::variant_alternative_t<static_cast<size_t>(Op::Lock) - 1, Request>, LockRequest>);
static_assert(std::is_same_v<std::variant_alternative_t<static_cast<size_t>(Op::Enrol) - 1, Request>, EnrolRequest>);
static_assert(std::is_same_v<std::variant_alternative_t<static_cast<size_t>(Op::Update) - 1, Request>, UpdateRequest>);
static_assert(std::is_same_v<std::variant_alternative_t<static_cast<size_t>(Op::Unlock) - 1, Request>, UnlockRequest>);

Op opOf(const Request &request)
{
    return static_cast<Op>(request.index() + 1);
}

Result<ByteView> encodeRequest(std::span<uint8_t> out, uint32_t requestId, const Request &request)
{
    SpanWriter w(out);
    wire::writeHeader(w, static_cast<uint16_t>(opOf(request)), requestId);
    std::visit([&](const auto &r) { body(w, r); }, request);
    return wire::finish(w);
}

Result<DecodedRequest> decodeRequest(ByteView message)
{
    if (message.size() > kMaxMessage)
        return fail(Errc::TooLarge);
    Reader in(message);
    auto header = wire::readHeader(in);
    if (!header)
        return std::unexpected(header.error());
    if (!knownOp(header->type))
        return fail(Errc::Unsupported);
    // Built in place: moving a variant of empty structs trips GCC's -Wmaybe-uninitialized.
    Result<DecodedRequest> decoded(std::in_place);
    decoded->header = *header;
    if (auto request = readRequest(static_cast<Op>(header->type), in); !request)
        return std::unexpected(request.error());
    else
        decoded->request = std::move(*request);
    if (auto ended = wire::end(in); !ended)
        return std::unexpected(ended.error());
    return decoded;
}

Result<ByteView> encodeError(std::span<uint8_t> out, Op op, uint32_t requestId, Error error)
{
    SpanWriter w(out);
    wire::writeHeader(w, static_cast<uint16_t>(op) | kReplyBit, requestId);
    wire::writeStatus(w, error);
    return wire::finish(w);
}

Result<ByteView> encodeReply(std::span<uint8_t> out, Op op, uint32_t requestId, const ReplyBody &body)
{
    if (!answers(op, body))
        return fail(Errc::Malformed);
    SpanWriter w(out);
    wire::writeHeader(w, static_cast<uint16_t>(op) | kReplyBit, requestId);
    wire::writeStatus(w, std::nullopt);
    replyBody(w, body);
    return wire::finish(w);
}

Result<DecodedReply> decodeReply(ByteView message)
{
    if (message.size() > kMaxMessage)
        return fail(Errc::TooLarge);
    Reader in(message);
    auto header = wire::readHeader(in);
    if (!header)
        return std::unexpected(header.error());
    if (!(header->type & kReplyBit) || !knownOp(header->type & ~kReplyBit))
        return fail(Errc::Malformed);
    header->type &= ~kReplyBit;
    auto status = wire::readStatus(in);
    if (!status)
        return std::unexpected(status.error());
    DecodedReply reply{ *header, *status, EmptyReply{} };
    if (!*status)
        reply.body = readReplyBody(static_cast<Op>(header->type), in);
    if (auto ended = wire::end(in); !ended)
        return std::unexpected(ended.error());
    return reply;
}

std::string_view custodyName(uint16_t type)
{
    switch (type) {
    case kCustodyPiv:
        return "card";
    case kCustodyTpm:
        return "tpm";
    case kCustodyPassphrase:
        return "passphrase";
    case kCustodyRecovery:
        return "recovery";
    default:
        return "other";
    }
}

} // namespace bsecret::proto
