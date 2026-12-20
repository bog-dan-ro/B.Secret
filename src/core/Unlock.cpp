// SPDX-License-Identifier: GPL-3.0-or-later
#include "Unlock.hpp"

#include "base/Audit.hpp"
#include "custody/Passphrase.hpp"
#include "custody/Recovery.hpp"
#include "custody/piv/Piv.hpp"
#include "proto/Native.hpp"

#include <algorithm>
#ifdef BSECRET_HAVE_TPM
#  include "custody/tpm/Tpm.hpp"
#endif

namespace bsecret::core {

namespace {

bool usable(const vault::Recipient &r, const Custodies &c)
{
    switch (r.type) {
    case vault::kTypePivP384:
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
        return false; // unknown types are kept, not opened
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
    if (r.type == vault::kTypePivP384 || r.type == vault::kTypeTpm)
        return e == Errc::PinRefused || e == Errc::Malformed;
    return e == Errc::AuthFailed || e == Errc::Malformed;
}

Result<SecureBuffer> unwrap(const vault::Recipient &r, ByteView secret, int tries, const vault::VaultId &id,
                            const Custodies &c)
{
    switch (r.type) {
    case vault::kTypePivP384:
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

// One audit line per attempt: the custody and how it ended (never the PIN or passphrase).
void logUnlock(uint16_t type, std::string_view result)
{
    audit::event("unlock", { { "custody", proto::custodyName(type) }, { "result", result } });
}

void logUnlock(uint16_t type, const Error &e)
{
    const std::string detail = std::to_string(e.detail); // the tries left for a refused PIN
    audit::event(
            "unlock",
            { { "custody", proto::custodyName(type) }, { "result", audit::errorName(e.code) }, { "detail", detail } });
}

} // namespace

Result<Opened> unlockMaster(const vault::Outer &outer, Prompter &prompter, const Custodies &custodies)
{
    for (const vault::Recipient &r : outer.recipients) {
        if (!usable(r, custodies))
            continue;
        for (;;) {
            int tries = proto::kTriesUnknown;
            if (r.type == vault::kTypePivP384) {
                auto left = piv::pinTries(*custodies.card);
                if (!left || *left == 0) { // no card, another card's error, or blocked: the next recipient
                    if (left)
                        logUnlock(r.type, "pin-blocked");
                    else
                        logUnlock(r.type, left.error());
                    break;
                }
                tries = *left;
            }
            auto answer = prompter.ask(proto::UnlockPrompt{ r.type, label(r), static_cast<int16_t>(tries) });
            if (!answer)
                return std::unexpected(answer.error());
            const auto &unlock = std::get<proto::UnlockAnswer>(*answer);
            if (unlock.cancelled) {
                logUnlock(r.type, "cancelled");
                break;
            }
            auto master = unwrap(r, unlock.pin, tries, outer.header.id, custodies);
            Opened opened;
            if (master && r.type == vault::kTypePivP384) {
                if (auto pin = secureArena().allocate(unlock.pin.size())) {
                    std::ranges::copy(unlock.pin, pin->data());
                    opened.cardPin = std::move(*pin);
                }
            }
            prompter.wipe();
            if (master) {
                logUnlock(r.type, "ok");
                opened.master = std::move(*master);
                opened.byCard = r.type == vault::kTypePivP384;
                return opened;
            }
            logUnlock(r.type, master.error());
            if (!retry(r, master.error().code))
                break;
        }
    }
    return fail(Errc::Policy);
}

} // namespace bsecret::core
