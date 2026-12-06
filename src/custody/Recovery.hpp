// SPDX-License-Identifier: GPL-3.0-or-later
// Recipient type 5: a generated 128-bit recovery key, shown to the user once as 26 base32
// characters. KEK = HKDF(IKM = key, salt = recipient salt, info = "B.Secret v1 recovery" || vault_id).
// With a key the test supplies, this is also the software test custody: no card, no TPM.
#pragma once

#include "vault/Recipient.hpp"

namespace bsecret::custody {

constexpr size_t kRecoveryKeySize = 16;
constexpr size_t kRecoveryTextSize = 32; // "ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ"

Result<SecureBuffer> newRecoveryKey();
Result<vault::Recipient> recoveryRecipient(ByteView key, const vault::VaultId &id, crypto::Key master);
// Errc::AuthFailed for a wrong key.
Result<SecureBuffer> recoveryUnwrap(ByteView key, const vault::Recipient &r, const vault::VaultId &id);

// RFC 4648 base32, upper case, groups of four separated by '-'.
Result<SecureBuffer> formatRecoveryKey(ByteView key);
// Case-insensitive; '-' and spaces are ignored. Errc::Malformed for anything else.
Result<SecureBuffer> parseRecoveryKey(ByteView text);

} // namespace bsecret::custody
