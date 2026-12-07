// SPDX-License-Identifier: GPL-3.0-or-later
// PIV card custody (recipient type 2): the master key is wrapped to a P-384 key in a retired
// key-management slot (0x82..0x95; PivApplet has 82..8C; never 9A/9C/9D). Wrapping is host-only ECDH
// against the slot's public key with an ephemeral key; unwrapping needs the card and its PIN.
//   KEK = HKDF-SHA256(IKM = ECDH x, salt = ephemeral point, info = "B.Secret v1 piv" || vault_id || slot)
// P-384 only: a slot holding a P-256 key is Unsupported (vault-format.md, type 1 retired).
// Raw PIV APDUs (OpenSC cannot see retired slots); GET METADATA is the YubiKey/PivApplet extension.
#pragma once

#include "ApduTransport.hpp"
#include "vault/Recipient.hpp"

namespace bsecret::piv {

struct SlotKey
{
    uint8_t slot = 0;
    uint8_t alg = 0;
    std::array<uint8_t, crypto::kP384PointSize> point{};
};

// Card session (no reset): SELECT, GET METADATA of the slot. A P-384 key with a valid public point;
// any other key is Unsupported.
Result<SlotKey> readSlotKey(ApduTransport &card, uint8_t slot);

// Card session (no reset): SELECT, empty VERIFY, which costs no try. The PIN tries left, for the
// prompt; kPinVerified if another client left the card verified (the count is then unknown).
constexpr int kPinVerified = -1;
Result<int> pinTries(ApduTransport &card);

// Host only: a type 2 recipient that opens master with the card's key.
Result<vault::Recipient> wrap(const SlotKey &key, ByteView label, const vault::VaultId &id, crypto::Key master);

// Card session, always ended with a card reset: SELECT; empty VERIFY, which must still report
// triesShown (what the prompt showed; anything else means someone used the card meanwhile);
// one VERIFY, never retried; GENERAL AUTHENTICATE with the recipient's ephemeral point. Then
// KEK and M. pin: 6..8 bytes.
Result<SecureBuffer> unwrap(ApduTransport &card, ByteView pin, int triesShown, const vault::Recipient &r,
                            const vault::VaultId &id);

} // namespace bsecret::piv
