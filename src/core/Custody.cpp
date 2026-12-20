// SPDX-License-Identifier: GPL-3.0-or-later
// The vault's custodies (handoff 10, stage 2, docs/manager.md). The manager names the list it wants, each item kept
// or new; B.QS's ConfirmCustody prompt shows the change, whatever the manager's grant (D1). Additions and a new order
// wrap the current master for the new custodies. Anything removed makes a new master (decision 5): every entry's data
// key is wrapped again, a kept card is wrapped again from its public point, and every other custody is entered again
// in B.QS — a TPM PIN, a passphrase, and the recovery key retyped or new. One commit at the end; a cancel at any step
// writes nothing. And CardInfo: what the card holds, for the setup.
#include "Core.hpp"

#include "Enrol.hpp"
#include "Entries.hpp"

#include "base/Audit.hpp"
#include "custody/Recovery.hpp"
#include "custody/piv/Piv.hpp"
#include "vault/VaultFile.hpp"

#include <set>

namespace bsecret::core {

namespace {

struct Plan
{
    std::vector<proto::CustodyLine> lines; // the ConfirmCustody prompt's: views into the request and the vault
    bool rotate = false;
    std::string custodies = "-", removed = "-"; // for the audit line: recipient types, never labels
    const char *recovery = "-"; // a recovery key through a new master: "retyped" or "new"
};

void add(std::string &list, uint16_t type)
{
    list = (list == "-" ? std::string() : list + ",") + std::string(proto::custodyName(type));
}

std::string_view cardLabel(const vault::Recipient &r)
{
    if (const auto piv = vault::parsePiv(r))
        return text(piv->label);
    return {};
}

bool known(uint16_t type)
{
    return type >= vault::kTypePivP384 && type <= vault::kTypeRecovery;
}

bool hasTpm([[maybe_unused]] const Custodies &c)
{
#ifdef BSECRET_HAVE_TPM
    return c.tpm.has_value();
#else
    return false;
#endif
}

// The wanted list against the vault and this machine, as Enrol checks its own: each recipient kept once, one TPM, one
// passphrase, one recovery key, each card slot once and retired (Malformed otherwise); a new card without a reader,
// a TPM to make without one, or a recipient of a type this core cannot wrap again (Unsupported).
Result<Plan> plan(const proto::CustodySetRequest &r, const std::vector<vault::Recipient> &old, const Custodies &c)
{
    Plan p;
    std::set<uint16_t> types;
    std::set<uint8_t> slots;
    std::set<size_t> kept;
    bool newCard = false, newTpm = false;
    for (const proto::CustodyItem &i : r.items) {
        uint16_t type = i.type;
        uint8_t slot = i.slot;
        if (i.type == proto::kCustodyKeep) {
            if (i.index >= old.size() || !kept.insert(i.index).second)
                return fail(Errc::Malformed);
            const vault::Recipient &k = old[i.index];
            type = k.type;
            const auto piv = vault::parsePiv(k);
            slot = piv ? piv->slot : 0;
            p.lines.push_back({ proto::CustodyChange::Kept, type, cardLabel(k) });
        } else {
            if (type == proto::kCustodyPiv && (slot < vault::kFirstRetiredSlot || slot > vault::kLastRetiredSlot))
                return fail(Errc::Malformed);
            newCard |= type == proto::kCustodyPiv;
            newTpm |= type == proto::kCustodyTpm;
            p.lines.push_back({ proto::CustodyChange::Added, type, i.label });
        }
        const bool fresh =
                type == proto::kCustodyPiv ? slots.insert(slot).second : !known(type) || types.insert(type).second;
        if (!fresh)
            return fail(Errc::Malformed);
        add(p.custodies, type);
    }
    p.rotate = kept.size() < old.size();
    for (size_t k = 0; k < old.size(); ++k) {
        if (kept.contains(k))
            continue;
        p.lines.push_back({ proto::CustodyChange::Removed, old[k].type, cardLabel(old[k]) });
        add(p.removed, old[k].type);
    }
    if (p.rotate) {
        for (const size_t k : kept) {
            if (!known(old[k].type))
                return fail(Errc::Unsupported); // a recipient this core cannot wrap a new master for
            newTpm |= old[k].type == vault::kTypeTpm; // a new sealed object
        }
    }
    if ((newCard && !c.card) || (newTpm && !hasTpm(c)))
        return fail(Errc::Unsupported);
    return p;
}

// The list as it is: nothing to do, nothing to ask.
bool unchanged(const proto::CustodySetRequest &r, size_t recipients)
{
    if (r.items.size() != recipients)
        return false;
    for (size_t k = 0; k < r.items.size(); ++k) {
        if (r.items[k].type != proto::kCustodyKeep || r.items[k].index != k)
            return false;
    }
    return true;
}

// A kept card through a new master: wrapped again to the public point the recipient holds, so neither the card nor
// its PIN is needed (a new ephemeral key).
Result<vault::Recipient> cardAgain(const vault::Recipient &r, const vault::VaultId &id, crypto::Key master)
{
    const auto body = vault::parsePiv(r);
    if (!body)
        return fail(Errc::Malformed);
    piv::SlotKey key{ body->slot, body->alg, {} };
    std::ranges::copy(body->cardPoint, key.point.begin());
    return piv::wrap(key, body->label, id, master);
}

} // namespace

// A vault with a recovery key, through a new master (Bogdan's review of handoff 10 § 9): the user retypes the key,
// which must open the vault's recovery recipient to the current master, or asks for a new one, generated and shown
// as at enrolment. A wrong key asks again.
Result<vault::Recipient> Core::recoveryAgain(const vault::Recipient &old, crypto::Key master, const char *&how)
{
    for (bool again = false;; again = true) {
        auto answer = m_prompter->ask(proto::RecoveryChoicePrompt{ again });
        if (!answer)
            return std::unexpected(answer.error());
        const auto &a = std::get<proto::UnlockAnswer>(*answer);
        if (a.cancelled)
            return fail(Errc::Policy);
        if (a.pin.empty()) {
            auto made = newRecipient({ proto::kCustodyRecovery, 0, {} }, m_vault.id, master, *m_prompter, m_custodies);
            if (made)
                how = "new";
            return made;
        }
        auto key = custody::parseRecoveryKey(a.pin);
        m_prompter->wipe();
        if (!key)
            continue;
        auto opened = custody::recoveryUnwrap(key->span(), old, m_vault.id);
        if (!opened || !crypto::equal(opened->span(), m_master.span()))
            continue;
        how = "retyped";
        return custody::recoveryRecipient(key->span(), m_vault.id, master);
    }
}

Result<ByteView> Core::custodySet(const proto::Peer &peer, const proto::Header &h, const proto::CustodySetRequest &r)
{
    if (unchanged(r, m_vault.recipients.size()))
        return proto::encodeReply(m_reply.span(), proto::Op::CustodySet, h.id, proto::EmptyReply{});
    Plan p;
    auto changed = [&]() -> Result<void> {
        auto planned = plan(r, m_vault.recipients, m_custodies);
        if (!planned)
            return std::unexpected(planned.error());
        p = std::move(*planned);
        auto answer = m_prompter->ask(proto::ConfirmCustodyPrompt{ peer.exe, p.rotate, p.lines });
        if (!answer)
            return std::unexpected(answer.error());
        if (std::get<proto::Consent>(*answer) == proto::Consent::Deny)
            return fail(Errc::Policy);

        SecureBuffer fresh; // the new master, when something is removed
        if (p.rotate) {
            auto m = secureArena().allocate(vault::kMasterSize);
            if (!m)
                return std::unexpected(m.error());
            crypto::randomBytes(m->span());
            fresh = std::move(*m);
        }
        const crypto::Key to = p.rotate ? fresh.span().first<crypto::kKeySize>() : master();
        const auto oldRecovery = std::ranges::find_if(
                m_vault.recipients, [](const vault::Recipient &x) { return x.type == vault::kTypeRecovery; });
        vault::Vault next = m_vault;
        next.recipients.clear();
        for (const proto::CustodyItem &i : r.items) {
            const bool keep = i.type == proto::kCustodyKeep;
            const vault::Recipient *old = keep ? &m_vault.recipients[i.index] : nullptr;
            const uint16_t type = keep ? old->type : i.type;
            Result<vault::Recipient> made = fail(Errc::Unsupported);
            if (keep && !p.rotate)
                made = *old;
            else if (keep && type == vault::kTypePivP384)
                made = cardAgain(*old, m_vault.id, to);
            else if (type == vault::kTypeRecovery && p.rotate && oldRecovery != m_vault.recipients.end())
                made = recoveryAgain(*oldRecovery, to, p.recovery);
            else
                made = newRecipient({ type, i.slot, i.label }, m_vault.id, to, *m_prompter, m_custodies);
            if (!made)
                return std::unexpected(made.error());
            next.recipients.push_back(std::move(*made));
        }
        if (p.rotate) {
            if (auto rewrapped = vault::rewrapKeys(next, master(), to); !rewrapped)
                return rewrapped;
        }
        auto bytes = vault::writeVault(next, to);
        if (!bytes)
            return std::unexpected(bytes.error());
        if (auto written = vault::writeVaultFile(m_dir, *bytes); !written)
            return written;
        m_vault = std::move(next);
        if (p.rotate)
            m_master = std::move(fresh);
        return {};
    }();
    audit::event("custody",
                 { { "exe", peer.exe },
                   { "custodies", p.custodies },
                   { "removed", p.removed },
                   { "rotated", p.rotate ? "yes" : "no" },
                   { "recovery", p.recovery },
                   { "result", changed ? "ok" : audit::errorName(changed.error().code) } });
    if (!changed)
        return std::unexpected(changed.error());
    return proto::encodeReply(m_reply.span(), proto::Op::CustodySet, h.id, proto::EmptyReply{});
}

// The retired slots that hold a key, read without a PIN (no try spent): the manager offers the P-384 ones at setup.
// No card, no reader, or a card that is not PIV: not present.
Result<ByteView> Core::cardInfo(const proto::Header &h)
{
    proto::CardInfoReply out;
    if (m_custodies.card) {
        if (auto slots = piv::retiredSlots(*m_custodies.card)) {
            out.present = true;
            for (const piv::SlotAlg &s : *slots)
                out.keys.push_back({ s.slot, s.alg });
        }
    }
    return proto::encodeReply(m_reply.span(), proto::Op::CardInfo, h.id, out);
}

} // namespace bsecret::core
