// SPDX-License-Identifier: LGPL-3.0-or-later
// What the three protocols share (docs/protocols.md): one message per SOCK_SEQPACKET packet of at most
// kMaxMessage bytes, an 8-byte little-endian header, replies that start with a status, and the vault
// index's field encodings. Decoders take the whole packet, return views into it and refuse anything
// that does not use it exactly; encoders write into a buffer the caller owns.
#pragma once

#include "base/Bytes.hpp"
#include "base/Error.hpp"

#include <array>
#include <optional>
#include <string_view>
#include <vector>

namespace bsecret::proto {

constexpr size_t kMaxMessage = 64 * 1024;
constexpr size_t kHeaderSize = 8; // type u16 | flags u16 (0) | id u32
constexpr uint16_t kReplyBit = 0x8000;

using SecretId = std::array<uint8_t, 16>;

struct Header
{
    uint16_t type = 0;
    uint32_t id = 0;
};

struct Attribute
{
    std::string_view name; // u8 length
    std::string_view value; // u16 length
};
using Attributes = std::vector<Attribute>;

// A program's own question (native Ask, Ask prompt; docs/protocols.md §1, §3), drawn by B.QS.
enum class AskKind : uint8_t {
    Secret = 1, // a hidden answer
    NewSecret = 2, // a hidden answer B.QS asks for twice
    Text = 3, // a visible answer
    Confirm = 4, // yes or no
    Message = 5, // one button
};
constexpr uint8_t kLastAskKind = static_cast<uint8_t>(AskKind::Message);
constexpr size_t kMaxAskText = 4096; // the description
constexpr size_t kMaxAskAnswer = 255;

// What the manager does with the smart card (native CardPin, CardGenerate; the CardSecret prompt names it too).
enum class CardAction : uint8_t {
    ChangePin = 1,
    ChangePuk = 2,
    UnblockPin = 3, // with the PUK
    Generate = 4, // a key in a retired slot: the CardSecret prompt's only, CardPin takes 1..3
};
constexpr uint8_t kLastCardPinAction = static_cast<uint8_t>(CardAction::UnblockPin);

// A reply's status: nothing for success, else the error (detail as i32 on the wire).
using ReplyStatus = std::optional<Error>;

namespace wire {

// Reads the header and checks its flags; in is left at the body.
Result<Header> readHeader(Reader &in);
void writeHeader(SpanWriter &out, uint16_t type, uint32_t id);
// status u8 (0 = ok, else the Errc value) || detail i32.
Result<ReplyStatus> readStatus(Reader &in);
void writeStatus(SpanWriter &out, const ReplyStatus &status);

std::string_view str8(Reader &in);
std::string_view str16(Reader &in);
void str8(SpanWriter &out, std::string_view s);
void str16(SpanWriter &out, std::string_view s);
// u16 count, each: name (u8 length), value (u16 length).
Attributes attributes(Reader &in);
void attributes(SpanWriter &out, const Attributes &a);
SecretId secretId(Reader &in);
// u32 length || bytes, at most max bytes.
ByteView blob32(Reader &in, size_t max);
void blob32(SpanWriter &out, ByteView b, size_t max);

// The written message, if the writer kept within its buffer and kMaxMessage; else TooLarge.
Result<ByteView> finish(const SpanWriter &out, size_t max = kMaxMessage);
// Ok if the reader consumed everything without overrunning; else Malformed.
Result<void> end(const Reader &in);

} // namespace wire

} // namespace bsecret::proto
