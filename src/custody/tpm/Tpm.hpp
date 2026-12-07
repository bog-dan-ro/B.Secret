// SPDX-License-Identifier: GPL-3.0-or-later
// TPM 2.0 custody (recipient type 3), through tpm2-tss ESYS. A random 32-byte KEK is sealed in a
// keyed-hash object whose authValue is the PIN, under a primary created on demand from a fixed
// ECC P-384 / AES-256 storage template in the owner hierarchy (same TPM, same key: nothing is persisted, and
// every handle is flushed). The sealed object is dictionary-attack protected: the TPM's lockout
// plays the card's retry counter. Create, Load and Unseal run in an HMAC session salted with the
// primary; Create sends the PIN and the KEK encrypted, Unseal returns the KEK encrypted, and the
// PIN itself never crosses the bus in Unseal (it keys the session HMAC).
// Not covered: the primary is not certified (no EK check), so an active attacker on the TPM bus
// could stand in for it; clearing the owner hierarchy orphans every type 3 recipient.
#pragma once

#include "vault/Recipient.hpp"

#include <string>

namespace bsecret::tpm {

// A TCTI configuration such as "device:/dev/tpmrm0" or "swtpm:path=/run/swtpm/sock"; empty: the
// TSS default. pin: 1..32 bytes (an authValue is at most the SHA-256 digest size); the TPM drops
// trailing zero bytes of an authValue, so the PIN must be text.
Result<vault::Recipient> wrap(const std::string &tcti, ByteView pin, const vault::VaultId &id, crypto::Key master);
// Errc::PinRefused for a wrong PIN (the TPM's failure counter went up), PinBlocked in lockout,
// AuthFailed if the blobs were not made by this TPM or were changed.
Result<SecureBuffer> unwrap(const std::string &tcti, ByteView pin, const vault::Recipient &r, const vault::VaultId &id);

// The recipient's TPM2B_PUBLIC and TPM2B_PRIVATE unmarshal, each using its bytes exactly.
bool validBlobs(const vault::TpmBody &body);

} // namespace bsecret::tpm
