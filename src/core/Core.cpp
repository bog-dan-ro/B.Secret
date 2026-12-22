// SPDX-License-Identifier: GPL-3.0-or-later
#include "Core.hpp"

#include "Enrol.hpp"
#include "Entries.hpp"

#include "base/Audit.hpp"
#include "identity/Identity.hpp"
#include "vault/VaultFile.hpp"

#include <algorithm>
#include <ctime>
#include <unistd.h>

namespace bsecret::core {

namespace {

template <typename... F>
struct Overload : F...
{
    using F::operator()...;
};

bool has(const std::vector<vault::Attribute> &in, std::string_view name, std::string_view value)
{
    return std::ranges::any_of(in, [&](const vault::Attribute &a) { return a.name == name && a.value == value; });
}

// Attribute names are unique (Store refuses duplicates), so equal sizes and inclusion mean equal sets.
bool sameAttributes(const std::vector<vault::Attribute> &a, const std::vector<vault::Attribute> &b)
{
    return a.size() == b.size()
            && std::ranges::all_of(a, [&](const vault::Attribute &x) { return has(b, x.name, x.value); });
}

} // namespace

Core::Core(std::string dir, Fd lock, std::unique_ptr<Prompter> prompter, Custodies custodies, std::string managerPath,
           SecureBuffer reply, SecureBuffer out)
    : m_dir(std::move(dir)),
      m_managerPath(std::move(managerPath)),
      m_lock(std::move(lock)),
      m_prompter(std::move(prompter)),
      m_custodies(std::move(custodies)),
      m_reply(std::move(reply)),
      m_out(std::move(out))
{
}

Result<std::unique_ptr<Core>> Core::open(const std::string &dir, std::unique_ptr<Prompter> prompter,
                                         Custodies custodies, std::string managerPath)
{
    auto lock = vault::lockVault(dir);
    if (!lock)
        return std::unexpected(lock.error());
    auto reply = secureArena().allocate(proto::kMaxMessage);
    auto out = secureArena().allocate(proto::kHeaderSize + proto::kMaxMessage);
    if (!reply || !out)
        return fail(Errc::ArenaFull);
    return std::unique_ptr<Core>(new Core(dir, std::move(*lock), std::move(prompter), std::move(custodies),
                                          std::move(managerPath), std::move(*reply), std::move(*out)));
}

Result<ByteView> Core::handleForward(ByteView forward)
{
    auto f = proto::decodeForward(forward);
    if (!f)
        return std::unexpected(f.error());
    auto reply = handle(f->peer, f->message);
    if (!reply)
        return std::unexpected(reply.error());
    auto back = proto::encodeBack(m_out.span(), { f->conn, *reply });
    bsecret::wipe(m_reply.span());
    return back;
}

void Core::wipeOutput()
{
    bsecret::wipe(m_out.span());
}

void Core::lock()
{
    const bool wasUnlocked = !locked();
    m_master.reset();
    m_cardPin.reset();
    m_vault = {};
    m_grants.clear();
    m_sshGrants.clear();
    m_managerGrant.reset();
    if (m_cardEvents && m_custodies.card)
        m_custodies.card->unwatch();
    m_cardEvents.reset();
    if (wasUnlocked)
        m_prompter->note(true);
}

void Core::checkCard()
{
    if (!m_cardEvents)
        return;
    const auto now = m_custodies.card->presence();
    if (now && *now == *m_cardEvents)
        return;
    lock();
    audit::event("lock",
                 { { "exe", "-" },
                   { "reason", now || now.error().code == Errc::NotFound ? "card-removed" : "card-unknown" },
                   { "result", "ok" } });
}

crypto::Key Core::master() const
{
    return m_master.span().first<crypto::kKeySize>();
}

Result<ByteView> Core::handle(const proto::Peer &peer, ByteView message)
{
    auto decoded = proto::decodeRequest(message);
    if (!decoded) {
        // The broker decodes before it forwards, so this is rare; answer if there is a header to answer.
        Reader in(message);
        const auto header = proto::wire::readHeader(in);
        if (!header)
            return std::unexpected(decoded.error());
        return proto::encodeError(m_reply.span(), static_cast<proto::Op>(header->type), header->id, decoded.error());
    }
    const proto::Header &h = decoded->header;
    const auto op = static_cast<proto::Op>(h.type);

    // What the core can re-check of the broker's word (docs/protocols.md §2).
    identity::PeerIdentity claimed;
    claimed.exe = std::string(peer.exe);
    const auto owner = identity::ownerId(claimed);
    if (peer.uid != geteuid() || !owner || !sameBytes(*owner, peer.owner)) {
        audit::event("refused", { { "reason", "peer" }, { "exe", peer.exe } });
        return proto::encodeError(m_reply.span(), op, h.id, { Errc::Policy });
    }

    m_storedId.reset();
    m_decision = nullptr;
    m_ssoReason = nullptr;
    auto reply = run(peer, h, decoded->request);
    audit(op, peer, decoded->request, reply);
    if (!reply)
        return proto::encodeError(m_reply.span(), op, h.id, reply.error());
    return reply;
}

// The request's audit line (docs/hardening.md): what releases or changes a secret, enrolment and lock.
// Not Status, Search or Item, which release nothing; an unlock is logged per attempt (Unlock.cpp).
void Core::audit(proto::Op op, const proto::Peer &peer, const proto::Request &request,
                 const Result<ByteView> &reply) const
{
    const char *name = nullptr;
    switch (op) {
    case proto::Op::Store:
        name = "store";
        break;
    case proto::Op::Get:
        name = "get";
        break;
    case proto::Op::Delete:
        name = "delete";
        break;
    case proto::Op::Hmac:
        name = "hmac";
        break;
    case proto::Op::Derive:
        name = "derive";
        break;
    case proto::Op::Update:
        name = "update";
        break;
    case proto::Op::Lock:
        name = "lock";
        break;
    case proto::Op::Enrol:
        name = "enrol";
        break;
    case proto::Op::Sso:
        name = "sso";
        break;
    default:
        return;
    }
    const char *result = reply ? "ok" : audit::errorName(reply.error().code);
    if (const auto *e = std::get_if<proto::EnrolRequest>(&request)) {
        std::string custodies;
        for (const proto::WantedRecipient &w : e->recipients)
            custodies += (custodies.empty() ? "" : ",") + std::string(proto::custodyName(w.type));
        audit::event(name, { { "exe", peer.exe }, { "custodies", custodies }, { "result", result } });
        return;
    }
    if (op == proto::Op::Lock) {
        audit::event(name, { { "exe", peer.exe }, { "reason", "request" }, { "result", result } });
        return;
    }
    if (const auto *s = std::get_if<proto::SsoRequest>(&request)) {
        audit::event(name, { { "exe", peer.exe }, { "state", s->on ? "on" : "off" }, { "result", result } });
        return;
    }
    std::optional<proto::SecretId> id = m_storedId;
    std::visit(
            [&](const auto &r) {
                if constexpr (requires { r.id; })
                    id = r.id;
            },
            request);
    const std::string idHex = id ? audit::hex(*id) : std::string("-");
    if (m_decision && m_ssoReason)
        audit::event(name,
                     { { "exe", peer.exe },
                       { "id", idHex },
                       { "decision", m_decision },
                       { "sso", m_ssoReason },
                       { "result", result } });
    else if (m_decision)
        audit::event(name, { { "exe", peer.exe }, { "id", idHex }, { "decision", m_decision }, { "result", result } });
    else
        audit::event(name, { { "exe", peer.exe }, { "id", idHex }, { "result", result } });
}

Result<ByteView> Core::run(const proto::Peer &peer, const proto::Header &h, const proto::Request &request)
{
    if (std::holds_alternative<proto::StatusRequest>(request))
        return status(h);
    if (const auto *a = std::get_if<proto::AskRequest>(&request))
        return ask(peer, h, *a);
    if (std::holds_alternative<proto::SshIdentitiesRequest>(request))
        return sshIdentities(h);
    if (const auto *s = std::get_if<proto::SshSignRequest>(&request))
        return sshSign(peer, h, *s);
    if (std::holds_alternative<proto::LockRequest>(request)) {
        lock();
        return proto::encodeReply(m_reply.span(), proto::Op::Lock, h.id, proto::EmptyReply{});
    }
    if (const auto *e = std::get_if<proto::EnrolRequest>(&request))
        return enrol(peer, h, *e);
    // The card's: the manager's, behind the gate only, before any vault (Card.cpp).
    if (std::holds_alternative<proto::CardInfoRequest>(request))
        return isManager(peer) ? cardInfo(h) : fail(Errc::Policy);
    if (const auto *c = std::get_if<proto::CardPinRequest>(&request))
        return isManager(peer) ? cardPin(peer, h, *c) : fail(Errc::Policy);
    if (const auto *g = std::get_if<proto::CardGenerateRequest>(&request))
        return isManager(peer) ? cardGenerate(peer, h, *g) : fail(Errc::Policy);
    const auto op = static_cast<proto::Op>(h.type);
    const bool managerOp = proto::managerOp(op); // the card's, the gate only, are answered above
    if (managerOp && !isManager(peer)) // before the unlock: nobody else makes the user unlock for nothing
        return fail(Errc::Policy);
    if (auto unlocked = unlock(); !unlocked)
        return std::unexpected(unlocked.error());
    if (managerOp) {
        if (auto granted = managerGrant(peer); !granted)
            return std::unexpected(granted.error());
    }
    return std::visit(Overload{
                              [&](const proto::StoreRequest &r) { return store(peer, h, r); },
                              [&](const proto::SearchRequest &r) { return search(peer, h, r); },
                              [&](const proto::GetRequest &r) { return get(peer, h, r); },
                              [&](const proto::DeleteRequest &r) { return remove(peer, h, r); },
                              [&](const proto::HmacRequest &r) { return hmac(peer, h, r); },
                              [&](const proto::DeriveRequest &r) { return derive(peer, h, r); },
                              [&](const proto::ItemRequest &r) { return item(peer, h, r); },
                              [&](const proto::UpdateRequest &r) { return update(peer, h, r); },
                              [&](const proto::SsoRequest &r) { return sso(peer, h, r); },
                              [&](const proto::ManagerListRequest &r) { return managerList(peer, h, r); },
                              [&](const proto::ManagerGetRequest &r) { return managerGet(peer, h, r); },
                              [&](const proto::ManagerPutRequest &r) { return managerPut(peer, h, r); },
                              [&](const proto::ManagerChangeRequest &r) { return managerChange(peer, h, r); },
                              [&](const proto::CustodySetRequest &r) { return custodySet(peer, h, r); },
                              [&](const proto::UnlockRequest &) {
                                  return proto::encodeReply(m_reply.span(), proto::Op::Unlock, h.id,
                                                            proto::EmptyReply{});
                              },
                              [&](const auto &) -> Result<ByteView> { return fail(Errc::Unsupported); },
                      },
                      request);
}

Result<void> Core::unlock()
{
    if (!locked())
        return {};
    auto file = vault::readVaultFile(m_dir);
    if (!file)
        return std::unexpected(file.error());
    auto outer = vault::readOuter(*file);
    if (!outer)
        return std::unexpected(outer.error());
    auto unlocked = unlockMaster(*outer, *m_prompter, m_custodies);
    if (!unlocked)
        return std::unexpected(unlocked.error());
    auto opened = vault::openVault(*file, unlocked->master.span().first<crypto::kKeySize>());
    if (!opened)
        return std::unexpected(opened.error());
    m_master = std::move(unlocked->master);
    m_cardPin = std::move(unlocked->cardPin);
    m_vault = std::move(*opened);
    // Opened by the card: watch it from now on. A transport that cannot tell is not watched; a check that fails
    // here fails closed: the count is 16 bits, so the next check locks.
    if (unlocked->byCard && m_custodies.card) {
        auto events = m_custodies.card->presence();
        if (events)
            m_cardEvents = *events;
        else if (events.error().code != Errc::Unsupported)
            m_cardEvents = 0x10000;
    }
    m_prompter->note(false);
    return {};
}

// Every write goes through a copy: if serialising or writing fails, the vault in memory is unchanged.
Result<void> Core::commit(vault::Vault next)
{
    auto bytes = vault::writeVault(next, master());
    if (!bytes)
        return std::unexpected(bytes.error());
    if (auto written = vault::writeVaultFile(m_dir, *bytes); !written)
        return std::unexpected(written.error());
    m_vault = std::move(next);
    return {};
}

const vault::Entry *Core::findOwn(ByteView owner, const proto::SecretId &id) const
{
    for (const vault::Entry &e : m_vault.entries) {
        if (e.id == id && sameBytes(e.owner, owner))
            return &e;
    }
    return nullptr; // also for another owner's id: its existence is not revealed
}

// Whether B.QS started this very process from a system desktop entry, with this program (docs/sso.md, S1):
// B.QS keeps a record per such launch, keyed by the pidfd inode, which no other process ever has. A wrapper
// or a script runs another executable than the one B.QS started, and is not one. A failed query is a no.
bool Core::launched(const proto::Peer &peer)
{
    auto answer = m_prompter->ask(proto::LaunchQuery{ peer.inode });
    if (!answer)
        return false;
    const std::string_view program = std::get<proto::LaunchAnswer>(*answer).program;
    return !program.empty() && program == peer.exe;
}

// A raw release. Single sign-on first (handoff 05, A3): while it is on, an entry marked "always for this
// program" is released with no prompt to a clean program B.QS started from a system entry. Otherwise the
// grants of "until lock", then the prompt, which offers "always" only to such a program.
Result<void> Core::consent(const proto::Peer &peer, const vault::Entry &entry)
{
    auto grant = std::pair{ Bytes(entry.owner), entry.id };
    const bool marked = (entry.policy & vault::kPolicyAlways) != 0;
    const bool qualifies = m_vault.sso && peer.sso == identity::Clean::Yes && launched(peer);
    if (m_vault.sso && marked) {
        if (qualifies) {
            m_decision = "sso";
            return {};
        }
        m_ssoReason = peer.sso == identity::Clean::Yes ? "launch" : identity::cleanName(peer.sso).data();
    }
    if (m_grants.contains(grant)) {
        m_decision = "granted"; // "until lock", given earlier
        return {};
    }
    auto answer = m_prompter->ask(
            proto::ConsentPrompt{ peer.exe, entry.label, static_cast<uint8_t>(proto::Op::Get), qualifies });
    if (!answer)
        return std::unexpected(answer.error());
    const auto consent = std::get<proto::Consent>(*answer);
    if (consent == proto::Consent::Deny) {
        m_decision = "denied";
        return fail(Errc::Policy);
    }
    m_decision = "once";
    if (consent == proto::Consent::AllowUntilLock) {
        m_decision = "until-lock";
        m_grants.insert(std::move(grant));
    } else if (consent == proto::Consent::AllowAlways) {
        if (!qualifies)
            return fail(Errc::Malformed); // B.QS chose what the prompt did not offer
        vault::Vault next = m_vault;
        for (vault::Entry &e : next.entries) {
            if (e.id == grant.second && e.owner == grant.first)
                e.policy |= vault::kPolicyAlways;
        }
        if (auto committed = commit(std::move(next)); !committed) // entry is gone with the old index
            return std::unexpected(committed.error());
        m_decision = "always";
    }
    return {};
}

// Single sign-on on or off (SSO4): on only after B.QS's confirmation prompt, off at once. The switch is the
// vault header's flag, under the FileMAC: only the core writes it. The marks stay.
Result<ByteView> Core::sso(const proto::Peer &peer, const proto::Header &h, const proto::SsoRequest &r)
{
    if (r.on && !m_vault.sso) {
        auto answer = m_prompter->ask(proto::ConfirmSsoPrompt{ peer.exe });
        if (!answer)
            return std::unexpected(answer.error());
        if (std::get<proto::Consent>(*answer) == proto::Consent::Deny)
            return fail(Errc::Policy);
    }
    if (r.on != m_vault.sso) {
        vault::Vault next = m_vault;
        next.sso = r.on;
        if (auto committed = commit(std::move(next)); !committed)
            return std::unexpected(committed.error());
    }
    return proto::encodeReply(m_reply.span(), proto::Op::Sso, h.id, proto::EmptyReply{});
}

Result<ByteView> Core::status(const proto::Header &h)
{
    // A card's slot and label are plaintext in the file, as every recipient's type is (vault-format.md).
    const auto custody = [](const vault::Recipient &r) {
        proto::CustodyInfo c{ r.type, 0, {} };
        if (const auto piv = vault::parsePiv(r)) {
            c.slot = piv->slot;
            c.label = text(piv->label);
        }
        return c;
    };
    proto::StatusReply s;
    s.locked = locked();
#ifdef BSECRET_HAVE_TPM
    s.tpm = m_custodies.tpm.has_value();
#endif
    if (!locked()) {
        for (const vault::Recipient &r : m_vault.recipients)
            s.custodies.push_back(custody(r));
        s.sso = m_vault.sso;
        return proto::encodeReply(m_reply.span(), proto::Op::Status, h.id, s);
    }
    auto file = vault::readVaultFile(m_dir);
    auto outer = file ? vault::readOuter(*file) : Result<vault::Outer>(fail(Errc::NotFound));
    if (outer) {
        for (const vault::Recipient &r : outer->recipients)
            s.custodies.push_back(custody(r));
        s.sso = (outer->header.flags & vault::kFlagSso) != 0;
    }
    return proto::encodeReply(m_reply.span(), proto::Op::Status, h.id, s);
}

Result<ByteView> Core::store(const proto::Peer &peer, const proto::Header &h, const proto::StoreRequest &r)
{
    if (!uniqueNames(r.attributes))
        return fail(Errc::Malformed);
    if (proto::metadataSize(r.collection, r.label, r.attributes, r.contentType) > proto::kMaxMetadata)
        return fail(Errc::Malformed);
    vault::Entry e;
    e.owner.assign(peer.owner.begin(), peer.owner.end());
    e.collection = r.collection;
    e.label = r.label;
    for (const proto::Attribute &a : r.attributes)
        e.attributes.push_back({ std::string(a.name), std::string(a.value) });
    e.contentType = r.contentType;

    vault::Vault next = m_vault;
    if (r.replace) {
        // The replaced entry's mark stays (S5): libsecret stores with replace, so a password saved again would
        // otherwise drop the user's "always".
        std::erase_if(next.entries, [&](const vault::Entry &old) {
            const bool same = old.owner == e.owner && old.collection == e.collection
                    && sameAttributes(old.attributes, e.attributes);
            if (same)
                e.policy |= old.policy & vault::kPolicyAlways;
            return same;
        });
    }
    auto id = vault::putSecret(next, master(), std::move(e), r.value);
    if (!id)
        return std::unexpected(id.error());
    m_storedId = *id;
    if (auto committed = commit(std::move(next)); !committed)
        return std::unexpected(committed.error());
    return proto::encodeReply(m_reply.span(), proto::Op::Store, h.id, proto::StoreReply{ *id });
}

Result<ByteView> Core::search(const proto::Peer &peer, const proto::Header &h, const proto::SearchRequest &r)
{
    proto::SearchReply out;
    for (const vault::Entry &e : m_vault.entries) {
        if (!sameBytes(e.owner, peer.owner) || (!r.collection.empty() && e.collection != r.collection))
            continue;
        if (!std::ranges::all_of(r.attributes,
                                 [&](const proto::Attribute &a) { return has(e.attributes, a.name, a.value); }))
            continue;
        out.items.push_back({ e.id, e.collection, e.label, views(e.attributes), e.contentType, e.created, e.modified });
    }
    return proto::encodeReply(m_reply.span(), proto::Op::Search, h.id, out);
}

Result<ByteView> Core::item(const proto::Peer &peer, const proto::Header &h, const proto::ItemRequest &r)
{
    const vault::Entry *e = findOwn(peer.owner, r.id);
    if (!e)
        return fail(Errc::NotFound);
    return proto::encodeReply(m_reply.span(), proto::Op::Item, h.id,
                              proto::ItemReply{ { e->id, e->collection, e->label, views(e->attributes), e->contentType,
                                                  e->created, e->modified } });
}

// No consent: the caller writes its own entry, as with Store.
Result<ByteView> Core::update(const proto::Peer &peer, const proto::Header &h, const proto::UpdateRequest &r)
{
    if ((r.mask & proto::kUpdateAttributes) && !uniqueNames(r.attributes))
        return fail(Errc::Malformed);
    if (!findOwn(peer.owner, r.id))
        return fail(Errc::NotFound);
    vault::Vault next = m_vault;
    if (r.mask & proto::kUpdateValue) {
        if (auto set = vault::setSecret(next, master(), peer.owner, r.id, r.value); !set)
            return std::unexpected(set.error());
    }
    vault::Entry &e = *std::ranges::find_if(next.entries, [&](const vault::Entry &x) { return x.id == r.id; });
    if (r.mask & proto::kUpdateLabel)
        e.label = r.label;
    if (r.mask & proto::kUpdateAttributes) {
        e.attributes.clear();
        for (const proto::Attribute &a : r.attributes)
            e.attributes.push_back({ std::string(a.name), std::string(a.value) });
    }
    if (r.mask & proto::kUpdateValue)
        e.contentType = r.contentType;
    if (!metadataFits(e))
        return fail(Errc::Malformed);
    e.modified = static_cast<uint64_t>(std::time(nullptr));
    if (auto committed = commit(std::move(next)); !committed)
        return std::unexpected(committed.error());
    return proto::encodeReply(m_reply.span(), proto::Op::Update, h.id, proto::EmptyReply{});
}

Result<ByteView> Core::get(const proto::Peer &peer, const proto::Header &h, const proto::GetRequest &r)
{
    const vault::Entry *entry = findOwn(peer.owner, r.id);
    if (!entry)
        return fail(Errc::NotFound);
    if (auto allowed = consent(peer, *entry); !allowed)
        return std::unexpected(allowed.error());
    auto value = vault::getSecret(m_vault, master(), peer.owner, r.id);
    if (!value)
        return std::unexpected(value.error());
    return proto::encodeReply(m_reply.span(), proto::Op::Get, h.id, proto::GetReply{ value->span() });
}

Result<ByteView> Core::remove(const proto::Peer &peer, const proto::Header &h, const proto::DeleteRequest &r)
{
    if (!findOwn(peer.owner, r.id))
        return fail(Errc::NotFound);
    vault::Vault next = m_vault;
    std::erase_if(next.entries, [&](const vault::Entry &e) { return e.id == r.id; });
    if (auto committed = commit(std::move(next)); !committed)
        return std::unexpected(committed.error());
    m_grants.erase({ Bytes(peer.owner.begin(), peer.owner.end()), r.id });
    return proto::encodeReply(m_reply.span(), proto::Op::Delete, h.id, proto::EmptyReply{});
}

Result<ByteView> Core::hmac(const proto::Peer &peer, const proto::Header &h, const proto::HmacRequest &r)
{
    if (!findOwn(peer.owner, r.id))
        return fail(Errc::NotFound);
    auto value = vault::getSecret(m_vault, master(), peer.owner, r.id);
    if (!value)
        return std::unexpected(value.error());
    proto::HmacReply reply;
    crypto::hmacSha256(reply.mac, value->span(), r.data);
    return proto::encodeReply(m_reply.span(), proto::Op::Hmac, h.id, reply);
}

Result<ByteView> Core::derive(const proto::Peer &peer, const proto::Header &h, const proto::DeriveRequest &r)
{
    if (!findOwn(peer.owner, r.id))
        return fail(Errc::NotFound);
    auto value = vault::getSecret(m_vault, master(), peer.owner, r.id);
    auto key = secureArena().allocate(r.length);
    if (!value)
        return std::unexpected(value.error());
    if (!key)
        return std::unexpected(key.error());
    crypto::hkdf(key->span(), value->span(), {}, r.info);
    return proto::encodeReply(m_reply.span(), proto::Op::Derive, h.id, proto::DeriveReply{ key->span() });
}

namespace {

const char *askKindName(proto::AskKind kind)
{
    switch (kind) {
    case proto::AskKind::Secret:
        return "secret";
    case proto::AskKind::NewSecret:
        return "new-secret";
    case proto::AskKind::Text:
        return "text";
    case proto::AskKind::Confirm:
        return "confirm";
    case proto::AskKind::Message:
        return "message";
    }
    return "?";
}

} // namespace

// Another program's question (askpass, pinentry): B.QS shows it with the requester the broker found above
// the program's text; the answer goes back and nothing is kept. Needs no vault: it works before
// enrolment and while locked. The audit line names the programs, never the text or the answer's bytes.
Result<ByteView> Core::ask(const proto::Peer &peer, const proto::Header &h, const proto::AskRequest &r)
{
    const proto::AskPrompt prompt{
        peer.exe,   peer.parent.exe, peer.parent.name, peer.grandparent.exe, peer.grandparent.name,
        r.reported, r.kind,          r.title,          r.description,        r.prompt,
        r.ok,       r.cancel
    };
    auto answer = m_prompter->ask(prompt);
    Result<ByteView> reply = fail(Errc::Policy);
    if (!answer) {
        reply = std::unexpected(answer.error());
    } else {
        const auto &a = std::get<proto::UnlockAnswer>(*answer);
        const bool takesInput = r.kind == proto::AskKind::Secret || r.kind == proto::AskKind::NewSecret
                || r.kind == proto::AskKind::Text;
        if (!a.cancelled && !takesInput && !a.pin.empty())
            reply = fail(Errc::Malformed); // B.QS answered a confirmation with bytes
        else
            reply = proto::encodeReply(m_reply.span(), proto::Op::Ask, h.id,
                                       proto::AskReply{ !a.cancelled, a.cancelled ? ByteView{} : a.pin });
        m_prompter->wipe();
        audit::event("ask",
                     { { "exe", peer.exe },
                       { "requester", peer.parent.exe.empty() ? "-" : peer.parent.exe },
                       { "starter", peer.grandparent.exe.empty() ? "-" : peer.grandparent.exe },
                       { "kind", askKindName(r.kind) },
                       { "answer", a.cancelled ? "no" : "yes" } });
    }
    return reply;
}

// E1: only when there is no vault yet.
Result<ByteView> Core::enrol(const proto::Peer &peer, const proto::Header &h, const proto::EnrolRequest &r)
{
    if (!locked())
        return fail(Errc::Policy);
    if (auto existing = vault::readVaultFile(m_dir); existing)
        return fail(Errc::Policy);
    else if (existing.error().code != Errc::NotFound)
        return std::unexpected(existing.error());
    auto enrolled = enrolVault(r, peer.exe, *m_prompter, m_custodies);
    if (!enrolled)
        return std::unexpected(enrolled.error());
    auto bytes = vault::writeVault(enrolled->vault, enrolled->master.span().first<crypto::kKeySize>());
    if (!bytes)
        return std::unexpected(bytes.error());
    if (auto written = vault::writeVaultFile(m_dir, *bytes); !written)
        return std::unexpected(written.error());
    m_master = std::move(enrolled->master);
    m_vault = std::move(enrolled->vault);
    m_prompter->note(false);
    return proto::encodeReply(m_reply.span(), proto::Op::Enrol, h.id, proto::EmptyReply{});
}

} // namespace bsecret::core
