// SPDX-License-Identifier: GPL-3.0-or-later
#include "Enrol.hpp"

#include "custody/Passphrase.hpp"
#include "custody/Recovery.hpp"
#include "custody/piv/Piv.hpp"
#ifdef BSECRET_HAVE_TPM
#  include "custody/tpm/Tpm.hpp"
#endif

#include <set>

namespace bsecret::core {

static_assert(proto::kCustodyPiv == vault::kTypePivP384 && proto::kCustodyTpm == vault::kTypeTpm
              && proto::kCustodyPassphrase == vault::kTypePassphrase
              && proto::kCustodyRecovery == vault::kTypeRecovery);

namespace {

// First the request itself (a malformed one is malformed on any machine), then this machine.
Result<void> check(const proto::EnrolRequest &request, const Custodies &c)
{
    std::set<uint16_t> types;
    std::set<uint8_t> slots;
    for (const proto::WantedRecipient &w : request.recipients) {
        const bool fresh = w.type == proto::kCustodyPiv ? slots.insert(w.slot).second : types.insert(w.type).second;
        const bool retired = w.slot >= vault::kFirstRetiredSlot && w.slot <= vault::kLastRetiredSlot;
        if (!fresh || (w.type == proto::kCustodyPiv && !retired))
            return fail(Errc::Malformed); // one TPM, one passphrase, one recovery key; each slot once
    }
#ifdef BSECRET_HAVE_TPM
    const bool tpm = c.tpm.has_value();
#else
    const bool tpm = false;
#endif
    if ((!slots.empty() && !c.card) || (types.contains(proto::kCustodyTpm) && !tpm))
        return fail(Errc::Unsupported);
    return {};
}

bool allowed(const Result<proto::Answer> &answer)
{
    return answer && std::get<proto::Consent>(*answer) != proto::Consent::Deny;
}

// A new PIN or passphrase from B.QS; Policy if cancelled. The view lives until prompter.wipe().
Result<ByteView> newSecret(Prompter &prompter, uint16_t custody)
{
    auto answer = prompter.ask(proto::NewSecretPrompt{ custody });
    if (!answer)
        return std::unexpected(answer.error());
    const auto &secret = std::get<proto::UnlockAnswer>(*answer);
    if (secret.cancelled)
        return fail(Errc::Policy);
    return secret.pin;
}

} // namespace

Result<vault::Recipient> newRecipient(const proto::WantedRecipient &w, const vault::VaultId &id, crypto::Key master,
                                      Prompter &prompter, const Custodies &c)
{
    switch (w.type) {
    case proto::kCustodyPiv: {
        auto key = piv::readSlotKey(*c.card, w.slot); // a card session without PIN
        if (!key)
            return std::unexpected(key.error());
        return piv::wrap(*key, view(w.label), id, master);
    }
#ifdef BSECRET_HAVE_TPM
    case proto::kCustodyTpm: {
        auto pin = newSecret(prompter, w.type);
        if (!pin)
            return std::unexpected(pin.error());
        auto r = tpm::wrap(*c.tpm, *pin, id, master);
        prompter.wipe();
        return r;
    }
#endif
    case proto::kCustodyPassphrase: {
        auto passphrase = newSecret(prompter, w.type);
        if (!passphrase)
            return std::unexpected(passphrase.error());
        auto r = custody::passphraseRecipient(*passphrase, c.argon2, id, master);
        prompter.wipe();
        return r;
    }
    case proto::kCustodyRecovery: {
        auto key = custody::newRecoveryKey();
        if (!key)
            return std::unexpected(key.error());
        auto text = custody::formatRecoveryKey(key->span());
        if (!text)
            return std::unexpected(text.error());
        const std::string_view shown(reinterpret_cast<const char *>(text->data()), text->size());
        if (!allowed(prompter.ask(proto::ShowSecretPrompt{ w.type, shown })))
            return fail(Errc::Policy); // not written down: no recovery key, no vault
        return custody::recoveryRecipient(key->span(), id, master);
    }
    default:
        return fail(Errc::Unsupported);
    }
}

Result<Enrolled> enrolVault(const proto::EnrolRequest &request, std::string_view exe, Prompter &prompter,
                            const Custodies &custodies)
{
    if (auto checked = check(request, custodies); !checked)
        return std::unexpected(checked.error());
    proto::ConfirmEnrolPrompt confirm{ exe, {} };
    for (const proto::WantedRecipient &w : request.recipients)
        confirm.items.push_back({ w.type, w.label });
    auto answer = prompter.ask(confirm);
    if (!answer)
        return std::unexpected(answer.error());
    if (!allowed(answer))
        return fail(Errc::Policy);

    auto master = secureArena().allocate(vault::kMasterSize);
    if (!master)
        return std::unexpected(master.error());
    crypto::randomBytes(master->span());
    vault::Vault v = vault::newVault();
    for (const proto::WantedRecipient &w : request.recipients) {
        auto r = newRecipient(w, v.id, master->span().first<crypto::kKeySize>(), prompter, custodies);
        if (!r)
            return std::unexpected(r.error());
        v.recipients.push_back(std::move(*r));
    }
    return Enrolled{ std::move(*master), std::move(v) };
}

} // namespace bsecret::core
