// SPDX-License-Identifier: GPL-3.0-or-later
#include "Unlock.hpp"

#include "custody/Passphrase.hpp"
#include "custody/Recovery.hpp"
#include "custody/piv/Piv.hpp"
#ifdef BSECRET_HAVE_TPM
#  include "custody/tpm/Tpm.hpp"
#endif

namespace bsecret::core {

namespace {

bool usable(const vault::Recipient &r, const Custodies &c)
{
    switch (r.type) {
    case vault::kTypePivP256:
        return c.card != nullptr;
    case vault::kTypeTpm:
#ifdef BSECRET_HAVE_TPM
        return c.tpm.has_value();
#else
        return false;
#endif
    case vault::kTypePassphrase:
    case vault::kTypeRecovery:
        return true;
    default:
        return false; // P-384 has no custody yet; unknown types are kept, not opened
    }
}

std::string_view label(const vault::Recipient &r)
{
    if (const auto piv = vault::parsePiv(r))
        return { reinterpret_cast<const char *>(piv->label.data()), piv->label.size() };
    return {};
}

// Whether a failed unwrap is worth another prompt for the same recipient. For the card and the TPM only
// a refused PIN (or one of the wrong length) is: their AuthFailed means another card or TPM, which a
// second PIN does not change.
bool retry(const vault::Recipient &r, Errc e)
{
    if (r.type == vault::kTypePivP256 || r.type == vault::kTypeTpm)
        return e == Errc::PinRefused || e == Errc::Malformed;
    return e == Errc::AuthFailed || e == Errc::Malformed;
}

Result<SecureBuffer> unwrap(const vault::Recipient &r, ByteView secret, int tries, const vault::VaultId &id,
                            const Custodies &c)
{
    switch (r.type) {
    case vault::kTypePivP256:
        return piv::unwrap(*c.card, secret, tries, r, id);
#ifdef BSECRET_HAVE_TPM
    case vault::kTypeTpm:
        return tpm::unwrap(*c.tpm, secret, r, id);
#endif
    case vault::kTypePassphrase:
        return custody::passphraseUnwrap(secret, r, id);
    case vault::kTypeRecovery: {
        auto key = custody::parseRecoveryKey(secret);
        if (!key)
            return std::unexpected(key.error());
        return custody::recoveryUnwrap(key->span(), r, id);
    }
    default:
        return fail(Errc::Unsupported);
    }
}

} // namespace

Result<SecureBuffer> unlockMaster(const vault::Outer &outer, Prompter &prompter, const Custodies &custodies)
{
    for (const vault::Recipient &r : outer.recipients) {
        if (!usable(r, custodies))
            continue;
        for (;;) {
            int tries = proto::kTriesUnknown;
            if (r.type == vault::kTypePivP256) {
                auto left = piv::pinTries(*custodies.card);
                if (!left || *left == 0)
                    break; // no card, another card's error, or blocked: the next recipient
                tries = *left;
            }
            auto answer = prompter.ask(proto::UnlockPrompt{ r.type, label(r), static_cast<int16_t>(tries) });
            if (!answer)
                return std::unexpected(answer.error());
            const auto &unlock = std::get<proto::UnlockAnswer>(*answer);
            if (unlock.cancelled)
                break;
            auto master = unwrap(r, unlock.pin, tries, outer.header.id, custodies);
            prompter.wipe();
            if (master)
                return master;
            if (!retry(r, master.error().code))
                break;
        }
    }
    return fail(Errc::Policy);
}

} // namespace bsecret::core
