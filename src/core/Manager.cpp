// SPDX-License-Identifier: GPL-3.0-or-later
// The manager's operations (handoff 10, docs/manager.md): every owner's entries, for bsecret-manager only. The gate
// (isManager) is checked before an unlock; after it, B.QS's ManagerAccess prompt once per manager process until the
// vault locks. Each change is one commit, and one audit line per entry it touched.
#include "Core.hpp"

#include "Entries.hpp"

#include "base/Audit.hpp"

#include <ctime>
#include <set>

namespace bsecret::core {

namespace {

bool zero(const proto::SecretId &id)
{
    return std::ranges::all_of(id, [](uint8_t b) { return b == 0; });
}

// An owner the manager may name: "exe:" and an absolute path, as the identity layer makes them.
bool validOwner(std::string_view owner)
{
    return owner.size() <= proto::kMaxOwner && owner.starts_with("exe:/") && owner.find('\0') == std::string_view::npos;
}

proto::ManagerItem itemOf(const vault::Entry &e)
{
    return { text(e.owner), e.id,      e.collection, e.label, views(e.attributes),
             e.contentType, e.created, e.modified,   e.policy };
}

// The program an owner id names, as every other audit line writes it (the executable's path).
std::string_view exeOf(std::string_view owner)
{
    return owner.starts_with("exe:") ? owner.substr(4) : owner;
}

uint64_t now()
{
    return static_cast<uint64_t>(std::time(nullptr));
}

} // namespace

// The installed manager, nothing in it the user could have changed, and started by B.QS from its system entry: the
// single sign-on conditions (docs/sso.md) for one executable. A script running it, a terminal starting it, a preload
// or a tracer fail here, and then the user is not asked to unlock either.
bool Core::isManager(const proto::Peer &peer)
{
    const bool ok =
            !m_managerPath.empty() && peer.exe == m_managerPath && peer.sso == identity::Clean::Yes && launched(peer);
    if (!ok)
        audit::event("refused",
                     { { "reason", "manager" }, { "exe", peer.exe }, { "sso", identity::cleanName(peer.sso) } });
    return ok;
}

// A2 (handoff 10): one B.Secret prompt per manager process, valid until the vault locks.
Result<void> Core::managerGrant(const proto::Peer &peer)
{
    if (m_managerGrant == peer.inode)
        return {};
    auto answer = m_prompter->ask(proto::ManagerAccessPrompt{ peer.exe });
    if (!answer)
        return std::unexpected(answer.error());
    const bool yes = std::get<proto::Consent>(*answer) != proto::Consent::Deny;
    audit::event("manager", { { "exe", peer.exe }, { "decision", yes ? "granted" : "denied" } });
    if (!yes)
        return fail(Errc::Policy);
    m_managerGrant = peer.inode;
    return {};
}

Result<ByteView> Core::managerList(const proto::Peer &peer, const proto::Header &h, const proto::ManagerListRequest &r)
{
    const auto total = static_cast<uint32_t>(m_vault.entries.size());
    proto::ManagerListReply out{ m_vault.epoch, total, std::min(r.from, total), {} };
    size_t used = proto::kManagerListOverhead;
    for (; out.next < total; ++out.next) {
        proto::ManagerItem item = itemOf(m_vault.entries[out.next]);
        const size_t size = proto::encodedSize(item);
        if (used + size > proto::kMaxMessage)
            break;
        used += size;
        out.items.push_back(std::move(item));
    }
    if (out.items.empty() && out.next < total)
        return fail(Errc::TooLarge); // an entry stored before kMaxMetadata existed, too large to list
    if (r.from == 0)
        audit::event("manager-list", { { "exe", peer.exe }, { "entries", std::to_string(total) } });
    return proto::encodeReply(m_reply.span(), proto::Op::ManagerList, h.id, out);
}

Result<ByteView> Core::managerGet(const proto::Peer &, const proto::Header &h, const proto::ManagerGetRequest &r)
{
    const auto entry = std::ranges::find_if(m_vault.entries, [&](const vault::Entry &e) { return e.id == r.id; });
    if (entry == m_vault.entries.end())
        return fail(Errc::NotFound);
    auto value = vault::getSecret(m_vault, master(), entry->owner, r.id);
    audit::event("get",
                 { { "exe", exeOf(text(entry->owner)) },
                   { "id", audit::hex(r.id) },
                   { "decision", "manager" },
                   { "result", value ? "ok" : audit::errorName(value.error().code) } });
    if (!value)
        return std::unexpected(value.error());
    return proto::encodeReply(m_reply.span(), proto::Op::ManagerGet, h.id, proto::GetReply{ value->span() });
}

// A new entry for any owner, or a change to one in place. A new owner gets the entry re-encrypted for it (same id,
// fresh data key) and loses the old owner's "always" mark, which was about that other program.
Result<ByteView> Core::managerPut(const proto::Peer &, const proto::Header &h, const proto::ManagerPutRequest &r)
{
    if (((r.mask & proto::kPutOwner) && !validOwner(r.owner))
        || ((r.mask & proto::kPutAttributes) && !uniqueNames(r.attributes)))
        return fail(Errc::Malformed);
    vault::Vault next = m_vault;
    proto::SecretId id = r.id;
    const char *event = "update";
    std::string owner;
    if (zero(r.id)) {
        vault::Entry e;
        e.owner.assign(r.owner.begin(), r.owner.end());
        e.collection = r.collection;
        e.label = r.label;
        e.attributes = copies(r.attributes);
        e.contentType = r.contentType;
        if (!metadataFits(e))
            return fail(Errc::Malformed);
        owner = r.owner;
        auto made = vault::putSecret(next, master(), std::move(e), r.value);
        if (!made)
            return std::unexpected(made.error());
        id = *made;
        event = "store";
    } else {
        const auto at = std::ranges::find_if(next.entries, [&](const vault::Entry &e) { return e.id == r.id; });
        if (at == next.entries.end())
            return fail(Errc::NotFound);
        vault::Entry &e = *at;
        const Bytes oldOwner = e.owner;
        if (r.mask & proto::kPutCollection)
            e.collection = r.collection;
        if (r.mask & proto::kPutLabel)
            e.label = r.label;
        if (r.mask & proto::kPutAttributes)
            e.attributes = copies(r.attributes);
        if (r.mask & proto::kPutValue)
            e.contentType = r.contentType;
        if (!metadataFits(e))
            return fail(Errc::Malformed);
        const bool moved = (r.mask & proto::kPutOwner) && !sameBytes(oldOwner, view(r.owner));
        if (moved) {
            e.owner.assign(r.owner.begin(), r.owner.end());
            e.policy &= ~vault::kPolicyAlways;
        }
        owner = text(e.owner);
        if ((r.mask & proto::kPutValue) || moved) {
            // The value under the new owner's key: the new one, or the old one decrypted with the old owner's.
            auto old = (r.mask & proto::kPutValue) ? Result<SecureBuffer>(fail(Errc::NotFound))
                                                   : vault::getSecret(m_vault, master(), oldOwner, r.id);
            if (!(r.mask & proto::kPutValue) && !old)
                return std::unexpected(old.error());
            const ByteView value = (r.mask & proto::kPutValue) ? r.value : old->span();
            if (auto set = vault::setSecret(next, master(), view(owner), r.id, value); !set)
                return std::unexpected(set.error());
        }
        const auto again = std::ranges::find_if(next.entries, [&](const vault::Entry &x) { return x.id == r.id; });
        again->modified = now();
        if (moved)
            m_grants.erase({ oldOwner, r.id });
    }
    auto committed = commit(std::move(next));
    audit::event(event,
                 { { "exe", exeOf(owner) },
                   { "id", audit::hex(id) },
                   { "by", "manager" },
                   { "result", committed ? "ok" : audit::errorName(committed.error().code) } });
    if (!committed)
        return std::unexpected(committed.error());
    return proto::encodeReply(m_reply.span(), proto::Op::ManagerPut, h.id, proto::StoreReply{ id });
}

// One action on entries of any owners: all of them or none (an unknown or repeated id changes nothing).
Result<ByteView> Core::managerChange(const proto::Peer &, const proto::Header &h, const proto::ManagerChangeRequest &r)
{
    const std::set<proto::SecretId> ids(r.ids.begin(), r.ids.end());
    if (ids.size() != r.ids.size())
        return fail(Errc::Malformed);
    vault::Vault next = m_vault;
    std::vector<std::pair<std::string, proto::SecretId>> touched; // for the audit lines
    for (const proto::SecretId &id : r.ids) {
        const auto e = std::ranges::find_if(next.entries, [&](const vault::Entry &x) { return x.id == id; });
        if (e == next.entries.end())
            return fail(Errc::NotFound);
        touched.emplace_back(text(e->owner), id);
        if (r.action == proto::ManagerAction::Unmark) {
            e->policy &= ~vault::kPolicyAlways;
        } else if (r.action == proto::ManagerAction::SetCollection) {
            e->collection = r.collection;
            e->modified = now();
            if (!metadataFits(*e))
                return fail(Errc::Malformed);
        }
    }
    if (r.action == proto::ManagerAction::Delete)
        std::erase_if(next.entries, [&](const vault::Entry &e) { return ids.contains(e.id); });
    auto committed = commit(std::move(next));
    const char *event = r.action == proto::ManagerAction::Delete ? "delete"
            : r.action == proto::ManagerAction::Unmark           ? "unmark"
                                                                 : "update";
    const char *result = committed ? "ok" : audit::errorName(committed.error().code);
    for (const auto &[owner, id] : touched)
        audit::event(event,
                     { { "exe", exeOf(owner) }, { "id", audit::hex(id) }, { "by", "manager" }, { "result", result } });
    if (!committed)
        return std::unexpected(committed.error());
    if (r.action == proto::ManagerAction::Delete) {
        for (const auto &[owner, id] : touched)
            m_grants.erase({ Bytes(owner.begin(), owner.end()), id });
    }
    return proto::encodeReply(m_reply.span(), proto::Op::ManagerChange, h.id,
                              proto::ManagerChangeReply{ static_cast<uint16_t>(touched.size()) });
}

} // namespace bsecret::core
