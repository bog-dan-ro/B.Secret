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
// A new custody as Enrol and CustodySet name it: type, then for a card its slot and label.
void wanted(SpanWriter &out, uint16_t type, uint8_t slot, std::string_view label)
{
    out.u16(type);
    if (type == kCustodyPiv) {
        if (label.size() > kMaxCustodyLabel)
            return out.fail();
        out.u8(slot);
        wire::str8(out, label);
    } else if (type != kCustodyTpm && type != kCustodyPassphrase && type != kCustodyRecovery) {
        return out.fail();
    }
}
void body(SpanWriter &out, const EnrolRequest &r)
{
    if (r.recipients.empty() || r.recipients.size() > kMaxEnrol)
        return out.fail();
    out.u8(static_cast<uint8_t>(r.recipients.size()));
    for (const WantedRecipient &w : r.recipients)
        wanted(out, w.type, w.slot, w.label);
}
void body(SpanWriter &out, const CustodySetRequest &r)
{
    if (r.items.empty() || r.items.size() > kMaxEnrol)
        return out.fail();
    out.u8(static_cast<uint8_t>(r.items.size()));
    for (const CustodyItem &i : r.items) {
        if (i.type != kCustodyKeep) {
            wanted(out, i.type, i.slot, i.label);
            continue;
        }
        if (i.index >= kMaxEnrol)
            return out.fail();
        out.u16(kCustodyKeep);
        out.u8(i.index);
    }
}
void body(SpanWriter &, const CardInfoRequest &) { }
void body(SpanWriter &out, const CardPinRequest &r)
{
    const auto action = static_cast<uint8_t>(r.action);
    if (action < 1 || action > kLastCardPinAction)
        return out.fail();
    out.u8(action);
}
void body(SpanWriter &out, const CardGenerateRequest &r)
{
    out.u8(r.slot);
}
void body(SpanWriter &out, const ManagerListRequest &r)
{
    out.u32(r.from);
}
void body(SpanWriter &out, const ManagerGetRequest &r)
{
    id(out, r.id);
}
bool newEntry(const SecretId &i)
{
    return std::ranges::all_of(i, [](uint8_t b) { return b == 0; });
}
bool validPutMask(const SecretId &i, uint8_t mask)
{
    return newEntry(i) ? mask == kPutAll : mask != 0 && (mask & ~kPutAll) == 0;
}
void body(SpanWriter &out, const ManagerPutRequest &r)
{
    id(out, r.id);
    if (!validPutMask(r.id, r.mask) || ((r.mask & kPutOwner) && (r.owner.empty() || r.owner.size() > kMaxOwner)))
        return out.fail();
    out.u8(r.mask);
    if (r.mask & kPutOwner)
        wire::str8(out, r.owner);
    if (r.mask & kPutCollection)
        wire::str8(out, r.collection);
    if (r.mask & kPutLabel)
        wire::str16(out, r.label);
    if (r.mask & kPutAttributes)
        wire::attributes(out, r.attributes);
    if (r.mask & kPutValue) {
        wire::str8(out, r.contentType);
        wire::blob32(out, r.value, kMaxValue);
    }
}
void body(SpanWriter &out, const ManagerChangeRequest &r)
{
    const auto action = static_cast<uint8_t>(r.action);
    if (action < 1 || action > kLastManagerAction || r.ids.empty() || r.ids.size() > kMaxManagerIds)
        return out.fail();
    out.u8(action);
    if (r.action == ManagerAction::SetCollection)
        wire::str8(out, r.collection);
    out.u16(static_cast<uint16_t>(r.ids.size()));
    for (const SecretId &i : r.ids)
        id(out, i);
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

// The inverse of wanted(): false for a type that names no custody.
bool wanted(Reader &in, uint16_t type, uint8_t &slot, std::string_view &label)
{
    if (type == kCustodyPiv) {
        slot = in.u8();
        label = wire::str8(in);
        return label.size() <= kMaxCustodyLabel;
    }
    return type == kCustodyTpm || type == kCustodyPassphrase || type == kCustodyRecovery;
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
            if (!wanted(in, w.type, w.slot, w.label))
                in.fail();
            r.recipients.push_back(w);
        }
        return r;
    }
    case Op::CustodySet: {
        CustodySetRequest r;
        const uint8_t count = in.u8();
        if (count < 1 || count > kMaxEnrol)
            in.fail();
        for (uint8_t i = 0; i < count && in.ok(); ++i) {
            CustodyItem c;
            c.type = in.u16();
            if (c.type == kCustodyKeep) {
                c.index = in.u8();
                if (c.index >= kMaxEnrol)
                    in.fail();
            } else if (!wanted(in, c.type, c.slot, c.label)) {
                in.fail();
            }
            r.items.push_back(c);
        }
        return r;
    }
    case Op::CardInfo:
        return CardInfoRequest{};
    case Op::CardPin: {
        const uint8_t action = in.u8();
        if (action < 1 || action > kLastCardPinAction)
            in.fail();
        return CardPinRequest{ static_cast<CardAction>(action) };
    }
    case Op::CardGenerate:
        return CardGenerateRequest{ in.u8() };
    case Op::ManagerList:
        return ManagerListRequest{ in.u32() };
    case Op::ManagerGet:
        return ManagerGetRequest{ wire::secretId(in) };
    case Op::ManagerPut: {
        ManagerPutRequest r;
        r.id = wire::secretId(in);
        r.mask = in.u8();
        if (!validPutMask(r.id, r.mask))
            in.fail();
        if (r.mask & kPutOwner) {
            r.owner = wire::str8(in);
            if (r.owner.empty())
                in.fail();
        }
        if (r.mask & kPutCollection)
            r.collection = wire::str8(in);
        if (r.mask & kPutLabel)
            r.label = wire::str16(in);
        if (r.mask & kPutAttributes)
            r.attributes = wire::attributes(in);
        if (r.mask & kPutValue) {
            r.contentType = wire::str8(in);
            r.value = wire::blob32(in, kMaxValue);
        }
        return r;
    }
    case Op::ManagerChange: {
        ManagerChangeRequest r;
        const uint8_t action = in.u8();
        r.action = static_cast<ManagerAction>(action);
        if (action < 1 || action > kLastManagerAction)
            in.fail();
        if (r.action == ManagerAction::SetCollection)
            r.collection = wire::str8(in);
        const uint16_t count = in.u16();
        if (count < 1 || count > kMaxManagerIds || count > in.remaining() / 16)
            in.fail();
        for (uint16_t i = 0; i < count && in.ok(); ++i)
            r.ids.push_back(wire::secretId(in));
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

// A CardInfo reply as it can be: tries -1 (unknown) or more, the default flag known, each slot once and one the card can
// have (9A, 9C, 9D, 9E, a retired one), known users only; no card without a reader, no slot without a card.
bool validCardInfo(const CardInfoReply &r)
{
    if ((r.present && !r.reader) || r.pinTries < -1 || r.pukTries < -1
        || static_cast<uint8_t>(r.keyDefault) > static_cast<uint8_t>(KeyDefault::Unknown)
        || r.cardSlots.size() > kMaxCardSlots || (!r.present && !r.cardSlots.empty()))
        return false;
    for (size_t i = 0; i < r.cardSlots.size(); ++i) {
        const CardSlot &c = r.cardSlots[i];
        if (!cardInfoSlot(c.slot) || (c.usedBy & ~(kUsedByVault | kUsedBySsh)))
            return false;
        for (size_t j = 0; j < i; ++j) {
            if (r.cardSlots[j].slot == c.slot)
                return false;
        }
    }
    return true;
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

void managerItem(SpanWriter &out, const ManagerItem &i)
{
    if (i.owner.empty() || i.owner.size() > kMaxOwner)
        return out.fail();
    wire::str8(out, i.owner);
    id(out, i.id);
    wire::str8(out, i.collection);
    wire::str16(out, i.label);
    wire::attributes(out, i.attributes);
    wire::str8(out, i.contentType);
    out.u64(i.created);
    out.u64(i.modified);
    out.u32(i.policy);
}

ManagerItem managerItem(Reader &in)
{
    ManagerItem i;
    i.owner = wire::str8(in);
    if (i.owner.empty())
        in.fail();
    i.id = wire::secretId(in);
    i.collection = wire::str8(in);
    i.label = wire::str16(in);
    i.attributes = wire::attributes(in);
    i.contentType = wire::str8(in);
    i.created = in.u64();
    i.modified = in.u64();
    i.policy = in.u32();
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
    case Op::ManagerList:
        return std::holds_alternative<ManagerListReply>(body);
    case Op::ManagerGet:
        return std::holds_alternative<GetReply>(body);
    case Op::ManagerPut:
        return std::holds_alternative<StoreReply>(body);
    case Op::ManagerChange:
        return std::holds_alternative<ManagerChangeReply>(body);
    case Op::CardInfo:
        return std::holds_alternative<CardInfoReply>(body);
    case Op::CardGenerate:
        return std::holds_alternative<CardGenerateReply>(body);
    case Op::Delete:
    case Op::Lock:
    case Op::Enrol:
    case Op::Update:
    case Op::Unlock:
    case Op::Sso:
    case Op::CustodySet:
    case Op::CardPin:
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
                           for (const CustodyInfo &c : r.custodies) {
                               out.u16(c.type);
                               out.u8(c.slot);
                               wire::str8(out, c.label);
                           }
                           out.u8(r.sso ? 1 : 0);
                           out.u8(r.tpm ? 1 : 0);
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
                       [&](const ManagerListReply &r) {
                           if (r.items.size() > 0xffff || r.next > r.total)
                               return out.fail();
                           out.u64(r.epoch);
                           out.u32(r.total);
                           out.u32(r.next);
                           out.u16(static_cast<uint16_t>(r.items.size()));
                           for (const ManagerItem &i : r.items)
                               managerItem(out, i);
                       },
                       [&](const ManagerChangeReply &r) { out.u16(r.changed); },
                       [&](const CardInfoReply &r) {
                           if (!validCardInfo(r))
                               return out.fail();
                           out.u8(r.reader ? 1 : 0);
                           out.u8(r.present ? 1 : 0);
                           out.u16(static_cast<uint16_t>(r.pinTries));
                           out.u16(static_cast<uint16_t>(r.pukTries));
                           out.u8(r.keyAlg);
                           out.u8(static_cast<uint8_t>(r.keyDefault));
                           out.u8(static_cast<uint8_t>(r.cardSlots.size()));
                           for (const CardSlot &c : r.cardSlots) {
                               out.u8(c.slot);
                               out.u8(c.alg);
                               out.u8(c.usedBy);
                           }
                       },
                       [&](const CardGenerateReply &r) {
                           if (r.point[0] != 0x04)
                               return out.fail();
                           out.bytes(r.point);
                       },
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
        for (uint8_t i = 0; i < count && in.ok(); ++i) {
            CustodyInfo c;
            c.type = in.u16();
            c.slot = in.u8();
            c.label = wire::str8(in);
            r.custodies.push_back(c);
        }
        const uint8_t sso = in.u8();
        r.sso = sso == 1;
        const uint8_t tpm = in.u8();
        r.tpm = tpm == 1;
        if (locked > 1 || sso > 1 || tpm > 1)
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
    case Op::ManagerList: {
        ManagerListReply r;
        r.epoch = in.u64();
        r.total = in.u32();
        r.next = in.u32();
        const uint16_t count = in.u16();
        if (r.next > r.total || count > in.remaining() / (2 + 16 + 1 + 2 + 2 + 1 + 16 + 4)) { // the smallest item
            in.fail();
            return r;
        }
        for (uint16_t i = 0; i < count && in.ok(); ++i)
            r.items.push_back(managerItem(in));
        return r;
    }
    case Op::ManagerGet:
        return GetReply{ wire::blob32(in, kMaxValue) };
    case Op::ManagerPut:
        return StoreReply{ wire::secretId(in) };
    case Op::ManagerChange:
        return ManagerChangeReply{ in.u16() };
    case Op::CardInfo: {
        CardInfoReply r;
        const uint8_t reader = in.u8();
        const uint8_t present = in.u8();
        r.reader = reader == 1;
        r.present = present == 1;
        r.pinTries = static_cast<int16_t>(in.u16());
        r.pukTries = static_cast<int16_t>(in.u16());
        r.keyAlg = in.u8();
        r.keyDefault = static_cast<KeyDefault>(in.u8());
        const uint8_t count = in.u8();
        if (reader > 1 || present > 1 || count > kMaxCardSlots)
            in.fail();
        for (uint8_t i = 0; i < count && in.ok(); ++i) {
            const uint8_t slot = in.u8();
            const uint8_t alg = in.u8();
            r.cardSlots.push_back({ slot, alg, in.u8() });
        }
        if (!validCardInfo(r))
            in.fail();
        return r;
    }
    case Op::CardGenerate: {
        CardGenerateReply r;
        const ByteView point = in.bytes(kP384Point);
        if (point.size() == kP384Point)
            std::ranges::copy(point, r.point.begin());
        if (r.point[0] != 0x04)
            in.fail();
        return r;
    }
    case Op::Delete:
    case Op::Lock:
    case Op::Enrol:
    case Op::Update:
    case Op::Unlock:
    case Op::Sso:
    case Op::CustodySet:
    case Op::CardPin:
        return EmptyReply{};
    }
    in.fail();
    return EmptyReply{};
}

bool knownOp(uint16_t type)
{
    return type >= static_cast<uint16_t>(Op::Status) && type <= static_cast<uint16_t>(Op::CardGenerate);
}

} // namespace

// The Request alternatives follow the Op numbering.
static_assert(std::variant_size_v<Request> == static_cast<size_t>(Op::CardGenerate));
static_assert(
        std::is_same_v<std::variant_alternative_t<static_cast<size_t>(Op::CardPin) - 1, Request>, CardPinRequest>);
static_assert(
        std::is_same_v<std::variant_alternative_t<static_cast<size_t>(Op::CardInfo) - 1, Request>, CardInfoRequest>);
static_assert(std::is_same_v<std::variant_alternative_t<static_cast<size_t>(Op::CustodySet) - 1, Request>,
                             CustodySetRequest>);
static_assert(std::is_same_v<std::variant_alternative_t<static_cast<size_t>(Op::ManagerList) - 1, Request>,
                             ManagerListRequest>);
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

size_t metadataSize(std::string_view collection, std::string_view label, const Attributes &attributes,
                    std::string_view contentType)
{
    size_t n = 1 + collection.size() + 2 + label.size() + 2 + 1 + contentType.size();
    for (const Attribute &a : attributes)
        n += 1 + a.name.size() + 2 + a.value.size();
    return n;
}

size_t encodedSize(const ManagerItem &i)
{
    return 1 + i.owner.size() + 16 + metadataSize(i.collection, i.label, i.attributes, i.contentType) + 8 + 8 + 4;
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
