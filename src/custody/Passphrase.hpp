// SPDX-License-Identifier: GPL-3.0-or-later
// Recipient type 4: a passphrase. KEK = HKDF(IKM = Argon2id(passphrase, salt, ops, memory),
// empty salt, info = "B.Secret v1 passphrase" || vault_id).
#pragma once

#include "vault/Recipient.hpp"

namespace bsecret::custody {

// libsodium MODERATE: 11.5 s on the blade (UltraSPARC IIIi), about 1 s on amd64. Escrow is rare.
struct Argon2Params
{
    uint32_t ops = 3;
    uint32_t memKiB = 256 * 1024;
};

Result<vault::Recipient> passphraseRecipient(ByteView passphrase, Argon2Params params, const vault::VaultId &id,
                                             crypto::Key master);
// Errc::AuthFailed for a wrong passphrase.
Result<SecureBuffer> passphraseUnwrap(ByteView passphrase, const vault::Recipient &r, const vault::VaultId &id);

} // namespace bsecret::custody
