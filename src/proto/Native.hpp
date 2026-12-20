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
};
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
using Request = std::variant<StatusRequest, StoreRequest, SearchRequest, GetRequest, DeleteRequest, HmacRequest,
                             DeriveRequest, LockRequest, EnrolRequest, ItemRequest, UpdateRequest, UnlockRequest,
                             AskRequest, SshIdentitiesRequest, SshSignRequest, SsoRequest>;

Op opOf(const Request &request);
Result<ByteView> encodeRequest(std::span<uint8_t> out, uint32_t id, const Request &request);
struct DecodedRequest
{
    Header header;
    Request request;
};
Result<DecodedRequest> decodeRequest(ByteView message);

// Reply bodies, one per operation (Delete, Lock, Enrol, Update, Unlock and Sso have none).
struct StatusReply
{
    bool locked = true;
    std::vector<uint16_t> custodies; // recipient types the vault can be opened with
    bool sso = false; // single sign-on is on (while locked: as the vault's header says, not yet authenticated)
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
using ReplyBody = std::variant<StatusReply, StoreReply, SearchReply, GetReply, HmacReply, DeriveReply, EmptyReply,
                               ItemReply, AskReply, SshIdentitiesReply, SshSignReply>;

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
