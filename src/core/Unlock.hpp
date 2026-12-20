// SPDX-License-Identifier: GPL-3.0-or-later
// Opening the master key with the custodies at hand: the vault's recipients are tried in their order
// (the enrolment's choice). For each usable one the core prompts through B.QS: a wrong PIN, passphrase
// or recovery key prompts again; cancel moves on to the next recipient; a blocked PIN, an absent card
// or a failing TPM too.
#pragma once

#include "Prompter.hpp"
#include "custody/Passphrase.hpp"
#include "custody/piv/ApduTransport.hpp"
#include "vault/Vault.hpp"

#include <optional>
#include <string>

namespace bsecret::core {

struct Custodies
{
    piv::ApduTransport *card = nullptr; // null: no card reader, PIV recipients are skipped
    std::optional<std::string> tpm; // a TCTI ("" = the TSS default); none: TPM recipients are skipped
    custody::Argon2Params argon2; // for a passphrase recipient made at enrolment (E3: the format default)
};

// The master key, and the card PIN when the card opened it: the core keeps that while the vault is unlocked,
// for SSH signatures (handoff 05, A3); empty otherwise.
struct Opened
{
    SecureBuffer master;
    SecureBuffer cardPin;
    bool byCard = false; // the card opened it: the core locks again when the card leaves its reader
};
// Errc::Policy when every recipient was cancelled or unusable; a prompt channel error as it came.
Result<Opened> unlockMaster(const vault::Outer &outer, Prompter &prompter, const Custodies &custodies);

} // namespace bsecret::core
