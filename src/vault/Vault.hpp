// SPDX-License-Identifier: GPL-3.0-or-later
// Vault format v1 (docs/vault-format.md):
//   Header 64 | RecipientTable | Index = nonce || AEAD_K_index(IndexPlaintext, AAD = Header)
//   | Payloads | FileMAC = BLAKE2b-256(K_file, every byte before it)
// All integers little-endian. Reading order: header, recipients (unauthenticated), unwrap M
// with a custody, verify the FileMAC, and only then decrypt and parse the index.
#pragma once

#include "Recipient.hpp"

#include <string>
#include <vector>

namespace bsecret::vault {

using SecretId = std::array<uint8_t, 16>;

constexpr size_t kHeaderSize = 64;
constexpr uint16_t kVersion = 1;
constexpr uint16_t kSuite = 1; // HKDF-SHA256, XChaCha20-Poly1305, BLAKE2b-256 MAC
constexpr size_t kMaxRecipients = 16;
constexpr size_t kMaxRecipientBytes = 64 * 1024;
constexpr uint64_t kMaxIndexBytes = 16 << 20;
constexpr uint64_t kMaxPayloadBytes = 1 << 30;
constexpr size_t kMaxSecret = 1 << 20;
constexpr size_t kPadBlock = 64;
constexpr uint64_t kMaxFileBytes =
        kHeaderSize + kMaxRecipientBytes + kMaxIndexBytes + kMaxPayloadBytes + crypto::kMacSize;
// Header flags: bit 0 = single sign-on on (handoff 05, SSO4); every other bit is unsupported.
constexpr uint32_t kFlagSso = 1;
// An entry's policy bits, defined by the core: bit 0 = "always for this program" (SSO1).
constexpr uint32_t kPolicyAlways = 1;

struct Header
{
    uint16_t version = 0;
    uint16_t suite = 0;
    uint32_t flags = 0;
    VaultId id{};
    uint64_t epoch = 0;
    uint16_t recipients = 0;
    uint32_t recipientBytes = 0;
    uint64_t indexBytes = 0;
    uint64_t payloadBytes = 0;
};

struct Attribute
{
    std::string name; // u8 length
    std::string value; // u16 length
};

// One index entry. Metadata only; the value is in record, encrypted under the entry's own data
// key DK, which is stored wrapped under the owner's key.
struct Entry
{
    SecretId id{};
    Bytes owner; // 1..255 bytes from the identity layer, e.g. "exe:/usr/bin/ksshaskpass"
    std::string collection; // u8 length
    std::string label; // u16 length
    std::vector<Attribute> attributes;
    std::string contentType; // u8 length
    uint64_t created = 0;
    uint64_t modified = 0;
    uint64_t recordVersion = 0; // the epoch at which the value was last written
    uint32_t policy = 0; // tier and consent rule bits (defined by the core)
    std::array<uint8_t, kWrapSize> wrappedKey{}; // nonce || AEAD(K_owner, DK, AAD = id || owner || secret id)
    Bytes record; // nonce || AEAD(DK, pad64(value), AAD = ... || recordVersion)
};

struct Vault
{
    VaultId id{};
    uint64_t epoch = 0;
    bool sso = false; // the header's kFlagSso
    std::vector<Recipient> recipients;
    std::vector<Entry> entries;
};

struct Outer
{
    Header header;
    std::vector<Recipient> recipients;
};

// A new, empty vault with a random id. It needs at least one recipient before it is written.
Vault newVault();

// The header and the recipient table, checked against every bound and the file size. Not
// authenticated: use it to pick a recipient and unwrap M, then call openVault.
Result<Outer> readOuter(ByteView file);
// Verifies the FileMAC with M, then decrypts and parses the index.
Result<Vault> openVault(ByteView file, crypto::Key master);
// The index plaintext (count u32, entries), with each entry's record sliced out of payloads.
Result<std::vector<Entry>> parseIndex(ByteView plain, ByteView payloads);
// The inverse: the index plaintext and the payload area its offsets point into.
struct IndexBytes
{
    Bytes plain;
    Bytes payloads;
};
Result<IndexBytes> encodeIndex(const std::vector<Entry> &entries);

// Serialises the vault as epoch + 1 and, on success, makes that the vault's epoch.
Result<Bytes> writeVault(Vault &vault, crypto::Key master);

// Adds a secret: entry carries the metadata (owner, collection, label, attributes, content type,
// policy); id, times, recordVersion, wrappedKey and record are filled in. Returns the new id.
Result<SecretId> putSecret(Vault &vault, crypto::Key master, Entry entry, ByteView value);
// Replaces the value of owner's entry id under a fresh data key; the id and the creation time stay,
// the record version becomes the next write's epoch. NotFound for another owner's entry.
Result<void> setSecret(Vault &vault, crypto::Key master, ByteView owner, const SecretId &id, ByteView value);
// A new master (a rotation, decision 5): every entry's data key unwrapped with K_owner under from and wrapped again
// under to, with a fresh nonce; the records stay as they are. AuthFailed if a key does not open under from (the
// vault is unchanged then).
Result<void> rewrapKeys(Vault &vault, crypto::Key from, crypto::Key to);
// Decrypts a value for owner. Keys and AADs are derived from the requesting owner, so asking
// for another owner's secret fails with Errc::AuthFailed even if the caller picked the wrong entry.
Result<SecureBuffer> getSecret(const Vault &vault, crypto::Key master, ByteView owner, const SecretId &id);

} // namespace bsecret::vault
