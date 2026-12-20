// SPDX-License-Identifier: GPL-3.0-or-later
// Broker <-> core over their socketpair (docs/protocols.md §2). The broker forwards a client message
// verbatim with the peer it resolved; the core decodes that message again itself and answers with a
// native reply, which the broker passes back. The header's id is the broker's connection number.
#pragma once

#include "Wire.hpp"
#include "identity/Clean.hpp"

namespace bsecret::proto {

constexpr uint16_t kForward = 0x0100; // broker -> core
constexpr uint16_t kBack = 0x0101; // core -> broker
constexpr size_t kMaxExe = 4096;
constexpr size_t kMaxProcessName = 64; // a comm is at most 15 bytes; room to spare
// A Forward carries a whole client message plus the peer: up to three paths of kMaxExe each.
constexpr size_t kMaxCoreMessage = kMaxMessage + 16 * 1024;

// A process the peer descends from, as the broker found it (identity::parentOf).
struct Ancestor
{
    std::string_view exe; // u16 length, 0..kMaxExe; empty: it could not be identified (none, or non-dumpable)
    std::string_view name; // u8 length, 0..kMaxProcessName; its comm, which the process chooses itself
};

struct Peer
{
    ByteView owner; // u8 length, 1..255: identity::ownerId
    std::string_view exe; // u16 length, 1..kMaxExe
    uint32_t pid = 0; // for logs only
    uint32_t uid = 0;
    uint64_t cgroupId = 0;
    Ancestor parent{}; // who started the peer: for Ask, the program asking
    Ancestor grandparent{}; // who started that one
    uint64_t inode = 0; // the peer's pidfd inode: what B.QS's launch record is keyed by (single sign-on)
    identity::Clean sso = identity::Clean::NotChecked; // the broker's single sign-on check, for a Get
};

struct Forward
{
    uint32_t conn = 0;
    Peer peer;
    ByteView message; // the client's message, 1..kMaxMessage bytes
};
Result<ByteView> encodeForward(std::span<uint8_t> out, const Forward &forward);
Result<Forward> decodeForward(ByteView message);

struct Back
{
    uint32_t conn = 0;
    ByteView message; // the native reply, 1..kMaxMessage bytes
};
Result<ByteView> encodeBack(std::span<uint8_t> out, const Back &back);
Result<Back> decodeBack(ByteView message);

} // namespace bsecret::proto
