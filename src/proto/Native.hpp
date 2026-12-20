// SPDX-License-Identifier: GPL-3.0-or-later
// The native API, client <-> bsecretd (docs/protocols.md §1). The client never names an owner: the
// broker derives it from the connection, and every operation acts on the caller's own entries.
#pragma once

#include "Wire.hpp"

#include <variant>

namespace bsecret::proto {

constexpr size_t kMaxValue = 60 * 1024;
constexpr size_t kMacSize = 32;
constexpr size_t kMaxDerived = 64;

// The vault's recipient types (vault/Recipient.hpp), as Enrol names them. The card is a P-384 slot
// (type 2); type 1, P-256, is retired.
constexpr uint16_t kCustodyPiv = 2;
constexpr uint16_t kCustodyTpm = 3;
constexpr uint16_t kCustodyPassphrase = 4;
constexpr uint16_t kCustodyRecovery = 5;
// "card", "tpm", "passphrase", "recovery" or "other": for people and the audit log.
std::string_view custodyName(uint16_t type);
constexpr size_t kMaxEnrol = 16;
constexpr size_t kMaxCustodyLabel = 64;
// An entry's metadata as the wire encodes it (collection str8, label str16, attributes, content type str8): at most
// this, so that every entry fits a ManagerList reply with its owner (handoff 10). Checked by the core.
constexpr size_t kMaxMetadata = 60 * 1024;
constexpr size_t kMaxOwner = 255; // an owner id, as the vault stores it
constexpr size_t kMaxManagerIds = 1024; // the entries one ManagerChange acts on
// CustodySet: an item that keeps one of the vault's recipients rather than naming a new custody.
constexpr uint16_t kCustodyKeep = 0;
constexpr uint8_t kFirstCardSlot = 0x82; // CardInfo lists the retired slots, 0x82..0x95
constexpr uint8_t kLastCardSlot = 0x95;
constexpr size_t kMaxCardSlots = kLastCardSlot - kFirstCardSlot + 1;

enum class Op : uint16_t {
    Status = 1,
    Store = 2,
    Search = 3,
    Get = 4,
    Delete = 5,
    Hmac = 6,
    Derive = 7,
    Lock = 8,
    Enrol = 9,
    Item = 10,
    Update = 11,
    Unlock = 12,
    Ask = 13,
    // B.Secret's SSH agent (handoff 05, B): made by the broker from its agent socket, never accepted from a
    // native client (the broker refuses them there: their fields are the broker's word).
    SshIdentities = 14,
    SshSign = 15,
    // Single sign-on on or off (handoff 05, SSO4): on asks B.QS to confirm, off does not.
    Sso = 16,
    // The manager's (handoff 10, docs/manager.md): every owner's entries. The core runs them only for the installed
    // bsecret-manager, clean, that B.QS started from its entry, after B.QS's ManagerAccess prompt (until lock).
    ManagerList = 17,
    ManagerGet = 18,
    ManagerPut = 19,
    ManagerChange = 20,
    // The vault's custodies (handoff 10, stage 2): the manager's too, behind the same gate and grant; and what the card
    // holds, read without a PIN, behind the gate only (it needs no vault).
    CustodySet = 21,
    CardInfo = 22,
};
// The manager's operations (docs/manager.md), 17..22: the core runs them only for the installed manager (the gate), and
// the broker makes its clean check (docs/sso.md) for each, since the gate rests on it.
constexpr bool managerOp(Op op)
{
    return op >= Op::ManagerList && op <= Op::CardInfo;
}
constexpr size_t kMaxSshBlob = 2048; // a key, host key or signature blob
constexpr size_t kMaxSshData = 8192; // what ssh asks to sign
constexpr size_t kMaxSshSessionId = 64;
constexpr size_t kMaxKnownHosts = 8;
constexpr size_t kMaxKnownHostsField = 1024;
constexpr size_t kMaxSshKeys = 8;

// Requests.
struct StatusRequest
{
};
struct StoreRequest
{
    bool replace = false; // overwrite the caller's entry with the same collection and attributes
    std::string_view collection;
    std::string_view label;
    Attributes attributes;
    std::string_view contentType;
    ByteView value; // <= kMaxValue
};
struct SearchRequest
{
    std::string_view collection; // empty: every collection
    Attributes attributes; // all must match
};
struct GetRequest
{
    SecretId id{};
};
struct DeleteRequest
{
    SecretId id{};
};
struct HmacRequest
{
    SecretId id{};
    ByteView data; // <= kMaxValue
};
struct DeriveRequest
{
    SecretId id{};
    ByteView info; // u16 length
    uint8_t length = 0; // 1..kMaxDerived
};
struct LockRequest
{
};
// Creates the vault (only when there is none), with these recipients in this order.
struct WantedRecipient
{
    uint16_t type = 0; // kCustody*
    uint8_t slot = 0; // PIV only: a retired slot 0x82..0x95
    std::string_view label; // PIV only: <= kMaxCustodyLabel
};
struct EnrolRequest
{
    std::vector<WantedRecipient> recipients; // 1..kMaxEnrol
};
// One of the caller's entries, its metadata only.
struct ItemRequest
{
    SecretId id{};
};
// Changes one of the caller's entries in place: the id stays. mask: at least one of these bits, no
// other; only the fields it names are on the wire.
constexpr uint8_t kUpdateLabel = 1;
constexpr uint8_t kUpdateAttributes = 2;
constexpr uint8_t kUpdateValue = 4; // the value and its content type
struct UpdateRequest
{
    SecretId id{};
    uint8_t mask = 0;
    std::string_view label;
    Attributes attributes;
    std::string_view contentType;
    ByteView value; // <= kMaxValue
};
// Unlocks the vault (the unlock prompt if it is locked); nothing else.
struct UnlockRequest
{
};
// A question of the program that started the caller (askpass, pinentry), drawn by B.QS with the
// requester's identity above it; nothing is stored. All text is the program's own, untrusted.
struct AskRequest
{
    AskKind kind = AskKind::Secret;
    std::string_view title; // u8 length
    std::string_view description; // u16 length, <= kMaxAskText
    std::string_view prompt; // u8 length
    std::string_view ok; // u8 length: the yes button's label (empty: B.QS's own)
    std::string_view cancel; // u8 length
    std::string_view reported; // u8 length: what the requester says about its own client (gpg-agent's owner)
};
// The keys B.Secret's agent offers (v1: the card's PIV AUTH key, slot 9A).
struct SshIdentitiesRequest
{
};
// One signature for ssh (SIGN_REQUEST), with what the broker knows of the agent connection: the
// session-bind ssh sent on it (empty host key: none), known_hosts' name for the host ssh's command line
// names ("" if none), and the host-name fields of the known_hosts lines that carry the bound host key.
struct SshSignRequest
{
    ByteView key; // u16 length <= kMaxSshBlob: the public key blob ssh names
    ByteView data; // u16 length <= kMaxSshData
    uint32_t flags = 0;
    ByteView hostKey; // u16 length <= kMaxSshBlob
    ByteView sessionId; // u8 length <= kMaxSshSessionId
    ByteView bindSignature; // u16 length <= kMaxSshBlob
    std::string_view destination; // u8 length
    std::vector<std::string_view> knownHosts; // u8 count <= kMaxKnownHosts, each u16 length <= kMaxKnownHostsField
};
struct SsoRequest
{
    bool on = false;
};
// The entries from position from in the vault's index, as many as fit one reply.
struct ManagerListRequest
{
    uint32_t from = 0;
};
// The value of any owner's entry.
struct ManagerGetRequest
{
    SecretId id{};
};
// Creates an entry for any owner (id all zero: mask must be kPutAll), or changes one in place (at least one bit; the
// id stays). A new owner re-encrypts the entry for that owner. Only the fields the mask names are on the wire, in
// this order.
constexpr uint8_t kPutOwner = 1;
constexpr uint8_t kPutCollection = 2;
constexpr uint8_t kPutLabel = 4;
constexpr uint8_t kPutAttributes = 8;
constexpr uint8_t kPutValue = 16; // the value and its content type
constexpr uint8_t kPutAll = kPutOwner | kPutCollection | kPutLabel | kPutAttributes | kPutValue;
struct ManagerPutRequest
{
    SecretId id{};
    uint8_t mask = 0;
    std::string_view owner; // u8 length, 1..kMaxOwner: "exe:" and an absolute path
    std::string_view collection;
    std::string_view label;
    Attributes attributes;
    std::string_view contentType;
    ByteView value; // <= kMaxValue
};
enum class ManagerAction : uint8_t {
    Delete = 1,
    Unmark = 2, // clear "always for this program" (single sign-on's mark)
    SetCollection = 3, // move to collection (the request's)
};
constexpr uint8_t kLastManagerAction = static_cast<uint8_t>(ManagerAction::SetCollection);
// One action on 1..kMaxManagerIds entries of any owners, all or none.
struct ManagerChangeRequest
{
    ManagerAction action = ManagerAction::Delete;
    std::string_view collection; // u8 length; only on the wire for SetCollection
    std::vector<SecretId> ids; // u16 count
};
// The custodies the vault is to open with, in the order the core is to try them: each item keeps one of the vault's
// recipients (type kCustodyKeep, its position in the vault) or is a new custody as Enrol names one. A recipient not
// kept is removed, and that makes a new master key (decision 5, docs/manager.md).
struct CustodyItem
{
    uint16_t type = kCustodyKeep; // or kCustody*
    uint8_t index = 0; // kCustodyKeep: the recipient's position in the vault, < kMaxEnrol
    uint8_t slot = 0; // a new card custody: a retired slot 0x82..0x95
    std::string_view label; // a new card custody: <= kMaxCustodyLabel
};
struct CustodySetRequest
{
    std::vector<CustodyItem> items; // 1..kMaxEnrol
};
struct CardInfoRequest
{
};
using Request =
        std::variant<StatusRequest, StoreRequest, SearchRequest, GetRequest, DeleteRequest, HmacRequest, DeriveRequest,
                     LockRequest, EnrolRequest, ItemRequest, UpdateRequest, UnlockRequest, AskRequest,
                     SshIdentitiesRequest, SshSignRequest, SsoRequest, ManagerListRequest, ManagerGetRequest,
                     ManagerPutRequest, ManagerChangeRequest, CustodySetRequest, CardInfoRequest>;

Op opOf(const Request &request);
Result<ByteView> encodeRequest(std::span<uint8_t> out, uint32_t id, const Request &request);
struct DecodedRequest
{
    Header header;
    Request request;
};
Result<DecodedRequest> decodeRequest(ByteView message);

// An entry's metadata as the wire encodes it (kMaxMetadata).
size_t metadataSize(std::string_view collection, std::string_view label, const Attributes &attributes,
                    std::string_view contentType);

// Reply bodies, one per operation (Delete, Lock, Enrol, Update, Unlock, Sso and CustodySet have none; ManagerGet
// answers as Get, ManagerPut as Store).
struct CustodyInfo
{
    uint16_t type = 0; // the recipient type
    uint8_t slot = 0; // a card's slot; 0 for the others
    std::string_view label; // u8 length: a card's label; empty for the others
};
struct StatusReply
{
    bool locked = true;
    std::vector<CustodyInfo> custodies; // u8 count: what the vault can be opened with, in the order the core tries
    bool sso = false; // single sign-on is on (while locked: as the vault's header says, not yet authenticated)
    bool tpm = false; // this machine has a TPM the core can make a custody with
};
struct StoreReply
{
    SecretId id{};
};
struct ItemInfo
{
    SecretId id{};
    std::string_view collection;
    std::string_view label;
    Attributes attributes;
    std::string_view contentType;
    uint64_t created = 0;
    uint64_t modified = 0;
};
struct SearchReply
{
    std::vector<ItemInfo> items;
};
struct GetReply
{
    ByteView value; // <= kMaxValue
};
struct HmacReply
{
    std::array<uint8_t, kMacSize> mac{};
};
struct DeriveReply
{
    ByteView key; // 1..kMaxDerived
};
struct EmptyReply
{
};
struct ItemReply
{
    ItemInfo item;
};
struct AskReply
{
    bool yes = false; // ok / yes; false: cancelled or no
    ByteView value; // u8 length, <= kMaxAskAnswer: the answer to a Secret, NewSecret or Text; empty otherwise
};
struct SshKey
{
    ByteView blob; // u16 length <= kMaxSshBlob
    std::string_view comment; // u8 length
};
struct SshIdentitiesReply
{
    std::vector<SshKey> keys; // u8 count <= kMaxSshKeys
};
struct SshSignReply
{
    ByteView signature; // u16 length <= kMaxSshBlob: the SSH signature blob
};
struct ManagerItem
{
    std::string_view owner; // u8 length, 1..kMaxOwner
    SecretId id{};
    std::string_view collection;
    std::string_view label;
    Attributes attributes;
    std::string_view contentType;
    uint64_t created = 0;
    uint64_t modified = 0;
    uint32_t policy = 0; // the vault's policy bits: bit 0 = "always for this program"
};
// Its size in a ManagerListReply: the core fills a reply up to kMaxMessage.
size_t encodedSize(const ManagerItem &item);
constexpr size_t kManagerListOverhead = kHeaderSize + 5 + 8 + 4 + 4 + 2; // header, status, epoch, total, next, count
struct ManagerListReply
{
    uint64_t epoch = 0; // the vault's: a listing whose epoch moves between replies starts again
    uint32_t total = 0; // entries in the vault
    uint32_t next = 0; // the position after the last item; total at the end
    std::vector<ManagerItem> items; // u16 count
};
struct ManagerChangeReply
{
    uint16_t changed = 0;
};
// A retired slot that holds a key, with the algorithm the card reports for it (0x14: P-384, the only one a custody
// takes).
struct CardSlot
{
    uint8_t slot = 0; // 0x82..0x95
    uint8_t alg = 0;
};
struct CardInfoReply
{
    bool present = false; // a PIV card answered
    std::vector<CardSlot> keys; // u8 count <= kMaxCardSlots: the retired slots holding a key; none unless present
};
using ReplyBody =
        std::variant<StatusReply, StoreReply, SearchReply, GetReply, HmacReply, DeriveReply, EmptyReply, ItemReply,
                     AskReply, SshIdentitiesReply, SshSignReply, ManagerListReply, ManagerChangeReply, CardInfoReply>;

// An error reply: header || status, nothing else.
Result<ByteView> encodeError(std::span<uint8_t> out, Op op, uint32_t id, Error error);
// A success reply: body must be the one op answers with.
Result<ByteView> encodeReply(std::span<uint8_t> out, Op op, uint32_t id, const ReplyBody &body);
struct DecodedReply
{
    Header header; // type without kReplyBit
    ReplyStatus status;
    ReplyBody body; // EmptyReply when status is set
};
Result<DecodedReply> decodeReply(ByteView message);

} // namespace bsecret::proto
