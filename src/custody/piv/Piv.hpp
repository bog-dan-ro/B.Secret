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

#include <optional>
#include <vector>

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

// A key reference's algorithm as its GET METADATA reports it: 0 for an empty slot.
struct SlotAlg
{
    uint8_t slot = 0;
    uint8_t alg = 0;
};

// What the card says about itself without a PIN (the manager's card page, handoff 10 D4). Card session (no reset):
// SELECT; empty VERIFY of the PIN (63Cx: tries left, no try spent); the PUK's tries from GET METADATA 81 where its tag
// 06 is YubiKey's (total, left), else from an empty VERIFY of the PUK, which PivApplet 0.9.0 answers like the PIN's
// (its tag 06 is the total); GET METADATA of the management key (9B: algorithm, and the default flag where the card
// has one — PivApplet 0.9.0 has none); GET METADATA of 9A, 9C, 9D, 9E and 82..95. A slot the card does not have
// (6A86) is left out; one without a key (metadata without an algorithm, or 6A88) is listed with algorithm 0.
constexpr int kTriesUnknown = -1; // a count the card did not give: a PIN left verified by another client, or a PUK
struct CardState
{
    int pinTries = kTriesUnknown;
    int pukTries = kTriesUnknown;
    uint8_t keyAlg = 0; // 0: the card did not say
    std::optional<bool> keyDefault; // none: the card does not say
    std::vector<SlotAlg> slots; // 9A, 9C, 9D, 9E, then the retired slots, as the card has them
};
Result<CardState> cardState(ApduTransport &card);

// Card session (no reset, no PIN): SELECT, GET METADATA of each reference: its algorithm, 0 for an empty slot. A
// reference the card does not have (6A86) is CardStatus.
Result<std::vector<uint8_t>> algorithms(ApduTransport &card, std::span<const uint8_t> refs);
// Card session (no reset): SELECT and the PUK's tries left, as cardState reads them.
Result<int> pukTries(ApduTransport &card);
// An empty session ended with a card reset: drops a verified PIN another client left behind.
Result<void> resetCard(ApduTransport &card);

// Card session, always ended with a card reset: SELECT; the tries of the PIN (Pin) or the PUK (Puk, Unblock) must
// still be triesShown (what the prompt showed: anything else means the card was used meanwhile); then one CHANGE
// REFERENCE DATA (Pin, Puk: current || next) or RESET RETRY COUNTER (Unblock: the PUK || a new PIN), each value padded
// to 8 bytes with FF, never retried. current, next: 6..8 bytes. A wrong current value is PinRefused with the tries
// left, a blocked one PinBlocked.
enum class PinChange { Pin, Puk, Unblock };
Result<void> changePin(ApduTransport &card, PinChange what, ByteView current, ByteView next, int triesShown);

// The management key's algorithms (GET METADATA 9B): 3DES (a 24-byte key), AES-128, -192, -256.
constexpr uint8_t kAlg3Des = 0x03;
constexpr uint8_t kAlgAes128 = 0x08;
constexpr uint8_t kAlgAes192 = 0x0A;
constexpr uint8_t kAlgAes256 = 0x0C;
constexpr uint8_t kManagementKey = 0x9B;
// The key length an algorithm takes; 0 for any other.
size_t managementKeySize(uint8_t alg);
// Card session, always ended with a card reset: SELECT; GET METADATA of slot, which must hold no key (Policy, detail:
// its algorithm); mutual authentication with the management key — GENERAL AUTHENTICATE on 9B for the card's witness,
// decrypted here, sent back with a challenge of ours whose encryption the card must return (a wrong key: AuthFailed);
// GENERATE ASYMMETRIC KEY PAIR, P-384, no certificate. The new key's public point. slot: retired, else Policy.
// challenge: ours, one cipher block; empty: random (tests replay a recorded session with its own).
Result<SlotKey> generate(ApduTransport &card, uint8_t slot, uint8_t keyAlg, ByteView key, ByteView challenge = {});

// The PIV AUTH key (slot 9A), which B.Secret's SSH agent signs with (handoff 05, B): as readSlotKey.
// The vault never uses 9A; only these two functions touch it.
constexpr uint8_t kAuthSlot = 0x9A;
constexpr size_t kSha384Size = 48;
Result<SlotKey> readAuthKey(ApduTransport &card);
// Card session, always ended with a card reset: SELECT; empty VERIFY, which must still report
// triesShown (when the PIN was typed; anything else means the PIN may have changed or someone used the
// card); one VERIFY, never retried; GENERAL AUTHENTICATE signing digest (SHA-384) with slot 9A's P-384
// key. The ECDSA signature as the card returns it (DER). pin: 6..8 bytes.
Result<Bytes> signAuth(ApduTransport &card, ByteView pin, int triesShown, std::span<const uint8_t, kSha384Size> digest);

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
