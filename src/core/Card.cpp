// SPDX-License-Identifier: GPL-3.0-or-later
// The smart card from the manager (handoff 10, D4, docs/manager.md): what it holds and how many tries are left, read
// without a PIN (CardInfo); its PIN and PUK changed, or the PIN unblocked with the PUK (CardPin); a P-384 key generated
// in an empty retired slot that no custody of the vault uses (CardGenerate). Behind the manager's gate only: the setup
// generates a key before any vault exists, and the CardSecret prompts in which B.QS takes the values are the
// confirmation (D1). PINs, PUKs and the management key reach the core only through B.QS; the card is reset after each
// use of one.
#include "Core.hpp"

#include "base/Audit.hpp"
#include "custody/piv/Piv.hpp"
#include "vault/VaultFile.hpp"

#include <cstdlib>

namespace bsecret::core {

namespace {

const char *actionName(proto::CardAction action)
{
    switch (action) {
    case proto::CardAction::ChangePin:
        return "change-pin";
    case proto::CardAction::ChangePuk:
        return "change-puk";
    case proto::CardAction::UnblockPin:
        return "unblock-pin";
    case proto::CardAction::Generate:
        return "generate";
    }
    return "?";
}

// B.Secret's SSH agent is on in this session (B.QS's setting, which the core passes on to the broker): it offers the
// key in 9A.
bool sshAgent()
{
    const char *agent = std::getenv("BSECRET_SSH_AGENT");
    return agent && std::string_view(agent) == "1";
}

// The management key as typed: exactly 2 * size hexadecimal digits.
Result<SecureBuffer> unhex(ByteView text, size_t size)
{
    if (size == 0 || text.size() != 2 * size)
        return fail(Errc::Malformed);
    auto key = secureArena().allocate(size);
    if (!key)
        return key;
    const auto nibble = [](uint8_t c) -> int {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        if (c >= 'A' && c <= 'F')
            return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < size; ++i) {
        const int high = nibble(text[2 * i]), low = nibble(text[2 * i + 1]);
        if (high < 0 || low < 0)
            return fail(Errc::Malformed);
        key->data()[i] = static_cast<uint8_t>(high << 4 | low);
    }
    return key;
}

} // namespace

// The slots the vault's card custodies use: authenticated while unlocked; while locked as the file's plaintext says
// (a planted file can only make a free slot look used, and CardGenerate never writes over a key anyway).
std::set<uint8_t> Core::vaultSlots() const
{
    std::set<uint8_t> slots;
    const auto add = [&](const std::vector<vault::Recipient> &recipients) {
        for (const vault::Recipient &r : recipients) {
            if (const auto piv = vault::parsePiv(r))
                slots.insert(piv->slot);
        }
    };
    if (!locked()) {
        add(m_vault.recipients);
        return slots;
    }
    if (auto file = vault::readVaultFile(m_dir)) {
        if (auto outer = vault::readOuter(*file))
            add(outer->recipients);
    }
    return slots;
}

// One value of a card operation, typed in B.QS's CardSecret prompt; copied into the arena, the prompt's buffer wiped.
// A cancel is Policy.
Result<SecureBuffer> Core::askCard(const proto::CardSecretPrompt &prompt)
{
    auto answer = m_prompter->ask(prompt);
    if (!answer)
        return std::unexpected(answer.error());
    const auto &a = std::get<proto::UnlockAnswer>(*answer);
    if (a.cancelled)
        return fail(Errc::Policy);
    auto value = secureArena().allocate(a.pin.size());
    if (value)
        std::ranges::copy(a.pin, value->data());
    m_prompter->wipe();
    return value;
}

// No card, no reader, or a card that is not PIV: said so, nothing else. The tries come from empty VERIFYs and GET
// METADATA, which spend none.
Result<ByteView> Core::cardInfo(const proto::Header &h)
{
    proto::CardInfoReply out;
    if (m_custodies.card) {
        auto state = piv::cardState(*m_custodies.card);
        out.reader = state || state.error().code != Errc::NotFound;
        if (state) {
            out.present = true;
            out.pinTries = static_cast<int16_t>(state->pinTries);
            out.pukTries = static_cast<int16_t>(state->pukTries);
            out.keyAlg = state->keyAlg;
            out.keyDefault = !state->keyDefault ? proto::KeyDefault::Unknown
                    : *state->keyDefault        ? proto::KeyDefault::Yes
                                                : proto::KeyDefault::No;
            const std::set<uint8_t> used = vaultSlots();
            const bool agent = sshAgent();
            for (const piv::SlotAlg &s : state->slots) {
                uint8_t by = used.contains(s.slot) ? proto::kUsedByVault : 0;
                if (agent && s.slot == piv::kAuthSlot && s.alg == vault::kAlgP384)
                    by |= proto::kUsedBySsh;
                out.cardSlots.push_back({ s.slot, s.alg, by });
            }
        }
    }
    return proto::encodeReply(m_reply.span(), proto::Op::CardInfo, h.id, out);
}

// The current value (PIN, or the PUK), then the new one, each in its own CardSecret prompt with the tries shown; the
// card only after both, once (a wrong current value is the reply, with the tries left). A PIN another client left
// verified is reset first, so that the card checks the current one. The core's own copy of the PIN (the SSH agent's,
// while unlocked) follows a new PIN.
Result<ByteView> Core::cardPin(const proto::Peer &peer, const proto::Header &h, const proto::CardPinRequest &r)
{
    const bool pin = r.action == proto::CardAction::ChangePin;
    auto changed = [&]() -> Result<void> {
        if (!m_custodies.card)
            return fail(Errc::Unsupported);
        piv::ApduTransport &card = *m_custodies.card;
        const auto count = [&]() -> Result<int> {
            auto tries = pin ? piv::pinTries(card) : piv::pukTries(card);
            if (!tries && tries.error().code == Errc::PinBlocked)
                return 0;
            return tries;
        };
        auto tries = count();
        if (tries && *tries < 0) { // verified by another client: a reset, then a count
            if (auto reset = piv::resetCard(card); !reset)
                return reset;
            tries = count();
        }
        if (!tries)
            return std::unexpected(tries.error());
        if (*tries < 0)
            return fail(Errc::Unsupported); // the card does not say (a PUK it gives no count for)
        if (*tries == 0)
            return fail(Errc::PinBlocked);
        using proto::CardSecret;
        auto current = askCard(
                { peer.exe, r.action, pin ? CardSecret::Pin : CardSecret::Puk, static_cast<int16_t>(*tries), 0, 0 });
        if (!current)
            return std::unexpected(current.error());
        auto next = askCard({ peer.exe, r.action,
                              r.action == proto::CardAction::ChangePuk ? CardSecret::NewPuk : CardSecret::NewPin,
                              proto::kTriesUnknown, 0, 0 });
        if (!next)
            return std::unexpected(next.error());
        const piv::PinChange what = pin                    ? piv::PinChange::Pin
                : r.action == proto::CardAction::ChangePuk ? piv::PinChange::Puk
                                                           : piv::PinChange::Unblock;
        if (auto done = piv::changePin(card, what, current->span(), next->span(), *tries); !done)
            return done;
        if (what != piv::PinChange::Puk && m_cardPin.size() > 0)
            m_cardPin = std::move(*next);
        return {};
    }();
    if (changed) {
        audit::event("card-pin", { { "exe", peer.exe }, { "action", actionName(r.action) }, { "result", "ok" } });
        return proto::encodeReply(m_reply.span(), proto::Op::CardPin, h.id, proto::EmptyReply{});
    }
    const std::string detail = std::to_string(changed.error().detail); // a refused PIN or PUK: the tries left
    audit::event("card-pin",
                 { { "exe", peer.exe },
                   { "action", actionName(r.action) },
                   { "result", audit::errorName(changed.error().code) },
                   { "detail", detail } });
    return std::unexpected(changed.error());
}

// Retired slots only (82..95: never 9A, 9C, 9D, 9E, whose keys and certificates are the SSH agent's and other
// programs'), none a custody of the vault uses, and only an empty one: a key there may belong to another vault or
// program, which this core cannot know. Checked before the prompt; the card checks the slot again in the session.
Result<ByteView> Core::cardGenerate(const proto::Peer &peer, const proto::Header &h,
                                    const proto::CardGenerateRequest &r)
{
    const char *reason = "-";
    piv::SlotKey made;
    auto generated = [&]() -> Result<void> {
        if (!proto::retiredCardSlot(r.slot)) {
            reason = "not-retired";
            return fail(Errc::Policy);
        }
        if (vaultSlots().contains(r.slot)) {
            reason = "custody";
            return fail(Errc::Policy);
        }
        if (!m_custodies.card)
            return fail(Errc::Unsupported);
        piv::ApduTransport &card = *m_custodies.card;
        const uint8_t refs[] = { piv::kManagementKey, r.slot };
        auto algs = piv::algorithms(card, refs);
        if (!algs)
            return std::unexpected(algs.error());
        if ((*algs)[1] != 0) {
            reason = "holds-key";
            return fail(Errc::Policy, (*algs)[1]);
        }
        const uint8_t keyAlg = (*algs)[0];
        const size_t keySize = piv::managementKeySize(keyAlg);
        if (keySize == 0)
            return fail(Errc::Unsupported, keyAlg);
        auto typed = askCard({ peer.exe, proto::CardAction::Generate, proto::CardSecret::ManagementKey,
                               proto::kTriesUnknown, r.slot, keyAlg });
        if (!typed)
            return std::unexpected(typed.error());
        auto key = unhex(typed->span(), keySize);
        typed->reset();
        if (!key)
            return std::unexpected(key.error());
        auto point = piv::generate(card, r.slot, keyAlg, key->span());
        if (!point) {
            if (point.error().code == Errc::Policy)
                reason = "holds-key"; // filled meanwhile
            return std::unexpected(point.error());
        }
        made = *point;
        return {};
    }();
    const uint8_t slot[] = { r.slot };
    audit::event("card-generate",
                 { { "exe", peer.exe },
                   { "slot", audit::hex(slot) },
                   { "reason", reason },
                   { "result", generated ? "ok" : audit::errorName(generated.error().code) } });
    if (!generated)
        return std::unexpected(generated.error());
    proto::CardGenerateReply out;
    out.point = made.point;
    return proto::encodeReply(m_reply.span(), proto::Op::CardGenerate, h.id, out);
}

} // namespace bsecret::core
