// SPDX-License-Identifier: GPL-3.0-or-later
// Vault format v1 recipients: each holds one wrap of the master key M (docs/vault-format.md).
#pragma once

#include "base/Bytes.hpp"
#include "base/Error.hpp"
#include "base/SecureArena.hpp"
#include "crypto/Crypto.hpp"

#include <array>
#include <optional>

namespace bsecret::vault {

using VaultId = std::array<uint8_t, 16>;

constexpr uint16_t kTypePivP256 = 1; // retired 2026-12 (P-256): readers refuse it, see vault-format.md
constexpr uint16_t kTypePivP384 = 2; // the card recipient
constexpr uint16_t kTypeTpm = 3;
constexpr uint16_t kTypePassphrase = 4;
constexpr uint16_t kTypeRecovery = 5;

constexpr uint16_t kRecipientCritical = 0x0001; // a reader that does not know the type must refuse the vault

constexpr size_t kMasterSize = crypto::kKeySize;
constexpr size_t kWrapSize = crypto::kNonceSize + kMasterSize + crypto::kTagSize;

struct Recipient
{
    uint16_t type = 0;
    uint16_t flags = 0;
    Bytes body; // ends with nonce[24] || XChaCha20-Poly1305(KEK, M)[48]
};

// The body before the wrap (what the type defines).
ByteView prefixOf(const Recipient &r);

// body = prefix || nonce || AEAD(kek, master, AAD = vault_id || type (u16) || prefix)
Recipient wrapMaster(uint16_t type, ByteView prefix, const VaultId &id, crypto::Key kek, crypto::Key master);
// Errc::AuthFailed: wrong KEK, or the recipient or vault id was changed.
Result<SecureBuffer> unwrapMaster(const Recipient &r, const VaultId &id, crypto::Key kek);

// Type 2: slot u8 (a retired key-management slot, 82..95), alg u8 (0x14, P-384), card public point
// and ephemeral public point (97 bytes each), label (u8 length, <= 64). Type 1 (P-256) is refused.
constexpr uint8_t kAlgP384 = 0x14;
constexpr uint8_t kFirstRetiredSlot = 0x82;
constexpr uint8_t kLastRetiredSlot = 0x95;
constexpr size_t kMaxLabel = 64;
struct PivBody
{
    uint8_t slot = 0;
    uint8_t alg = 0;
    ByteView cardPoint;
    ByteView ephemeralPoint;
    ByteView label;
};
std::optional<PivBody> parsePiv(const Recipient &r);
Bytes pivPrefix(const PivBody &body);

// Type 4: salt[16], ops u32, memory KiB u32 (Argon2id). Readers refuse ops outside 1..16 and
// memory outside 8 KiB..4 GiB, so a planted file cannot make the core spin or swap.
constexpr uint32_t kMaxArgonOps = 16;
constexpr uint32_t kMinArgonKiB = 8;
constexpr uint32_t kMaxArgonKiB = 4u << 20;
struct PassphraseBody
{
    ByteView salt;
    uint32_t ops = 0;
    uint32_t memKiB = 0;
};
std::optional<PassphraseBody> parsePassphrase(const Recipient &r);
Bytes passphrasePrefix(const PassphraseBody &body);

// Type 3: the TPM2B_PUBLIC and TPM2B_PRIVATE of a sealed KEK, each as u16 length || the structure as
// the TSS marshals it (TPM byte order inside), then pcrs u8 = 0 (a PCR policy; none in v1).
struct TpmBody
{
    ByteView publicArea;
    ByteView privateArea;
};
std::optional<TpmBody> parseTpm(const Recipient &r);
Bytes tpmPrefix(const TpmBody &body);

// Type 5: salt[16].
std::optional<ByteView> parseRecoverySalt(const Recipient &r);

// Checks a recipient read from a file: a known type must have its exact layout, an unknown one
// must not be critical, and a retired one (type 1) is Unsupported: its wrap is an offline exposure
// whether or not it is used.
Result<void> checkRecipient(const Recipient &r);

} // namespace bsecret::vault
