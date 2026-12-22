// SPDX-License-Identifier: GPL-3.0-or-later
// Enrolment (approved E1-E6): a new vault with the recipients the client asked for, in its order. B.QS
// shows the set and the user confirms it; a TPM PIN or a passphrase is typed into B.QS (NewSecret); the
// recovery key is generated here and shown only by B.QS (ShowSecret). The client sees none of them.
#pragma once

#include "Unlock.hpp"
#include "proto/Native.hpp"

namespace bsecret::core {

struct Enrolled
{
    SecureBuffer master;
    vault::Vault vault; // not yet written
};

// One new recipient that opens master, as enrolment makes it: the card's slot key read without a PIN; a TPM PIN or a
// passphrase typed into B.QS (NewSecret); a recovery key generated here and shown by B.QS (ShowSecret). Policy when
// the user cancels or does not write the recovery key down. CustodySet makes its new recipients so too.
Result<vault::Recipient> newRecipient(const proto::WantedRecipient &w, const vault::VaultId &id, crypto::Key master,
                                      Prompter &prompter, const Custodies &custodies);

// Malformed for a duplicate custody or slot, Unsupported for one this machine lacks (no card reader, no
// TPM), Policy when the user declines or cancels any step. Nothing is written here.
Result<Enrolled> enrolVault(const proto::EnrolRequest &request, std::string_view exe, Prompter &prompter,
                            const Custodies &custodies);

} // namespace bsecret::core
