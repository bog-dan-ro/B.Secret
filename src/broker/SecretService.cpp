// SPDX-License-Identifier: GPL-3.0-or-later
#include "SecretService.hpp"

#include "SecretServiceWire.hpp"

#include "base/Audit.hpp"
#include "base/SecureArena.hpp"
#include "identity/Clean.hpp"
#include "identity/Identity.hpp"
#include "proto/CoreChannel.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <optional>
#include <string_view>
#include <unistd.h>

namespace bsecret::broker {

using namespace dbus;

// What one D-Bus call asks of the core, and how far it has got.
enum class Kind {
    SearchItems, // Service.SearchItems: Search -> (unlocked, locked)
    CollectionSearch, // Collection.SearchItems: Search -> results
    CollectionGet, // Properties.Get/GetAll of the collection: Search (Items) or Status (Locked)
    GetSecrets, // per item: Item (content type), Get
    GetSecret, // Item, Get
    CreateItem, // Store
    SetSecret, // Update (value)
    SetProperty, // Update (label or attributes)
    Delete, // Delete
    Unlock, // Unlock
    Lock, // Lock
    ItemGet, // Item -> one property, or all (property empty)
};

struct SecretService::Call
{
    SecretService *service = nullptr;
    uint32_t conn = 0;
    Message message;
    Slot credentials;
    Kind kind = Kind::SearchItems;
    bool getAll = false; // Properties.GetAll rather than Get
    // The caller, from its ProcessFD.
    Bytes owner;
    std::string exe;
    uint32_t pid = 0, uid = 0;
    uint64_t cgroupId = 0;
    uint64_t inode = 0;
    identity::Clean sso = identity::Clean::NotChecked; // checked for GetSecret(s) only (docs/sso.md)
    // The call's arguments, owned: the native requests point into them.
    std::vector<proto::SecretId> ids;
    size_t at = 0; // GetSecrets: the item being released
    bool haveItem = false; // its Item step is done
    std::string contentType; // CreateItem/SetSecret: the secret's; GetSecret(s): the item's
    std::string session; // GetSecret(s): the caller's session path, echoed in each secret
    std::string label, property;
    std::vector<std::pair<std::string, std::string>> attributes;
    std::vector<std::string> objects; // Unlock/Lock: echoed
    uint8_t mask = 0;
    bool replace = false;
    Bytes value;
    struct Released
    {
        proto::SecretId id;
        std::string contentType;
        Bytes value;
    };
    std::vector<Released> released; // GetSecrets

    proto::Attributes attributeViews() const
    {
        proto::Attributes out;
        for (const auto &[name, v] : attributes)
            out.push_back({ name, v });
        return out;
    }
    ~Call()
    {
        wipe(value);
        for (Released &r : released)
            wipe(r.value);
    }
};

SecretService::SecretService(ToCore toCore) : m_toCore(std::move(toCore))
{
    m_request.resize(proto::kMaxMessage);
    m_forward.resize(proto::kMaxCoreMessage);
}

SecretService::~SecretService()
{
    m_calls.clear(); // their slots before the bus
}

std::unique_ptr<SecretService> SecretService::start(sd_event *event, ToCore toCore)
{
    const char *address = std::getenv("DBUS_SESSION_BUS_ADDRESS");
    if (!address || !*address)
        return nullptr; // no session bus of B.QS's: the native socket only (never the user bus, S1)
    std::unique_ptr<SecretService> s(new SecretService(std::move(toCore)));
    sd_bus *bus = nullptr;
    if (sd_bus_new(&bus) < 0)
        return nullptr;
    s->m_bus.reset(bus);
    sd_bus_slot *object = nullptr;
    int r = sd_bus_set_address(bus, address);
    if (r >= 0)
        r = sd_bus_set_bus_client(bus, 1);
    if (r >= 0)
        r = sd_bus_negotiate_fds(bus, 1); // ProcessFD arrives as a file descriptor
    if (r >= 0)
        r = sd_bus_start(bus);
    if (r >= 0)
        r = sd_bus_attach_event(bus, event, SD_EVENT_PRIORITY_NORMAL);
    if (r >= 0)
        r = sd_bus_add_fallback(bus, &object, kService, onMessage, s.get());
    if (r < 0) {
        std::fprintf(stderr, "bsecretd: no Secret Service: the session bus: %s\n", std::strerror(-r));
        return nullptr;
    }
    s->m_object.reset(object);
    r = sd_bus_request_name(bus, kName, 0); // neither queued nor replaceable
    if (r < 0) {
        sd_bus_creds *creds = nullptr;
        const char *exe = "?";
        if (sd_bus_get_name_creds(bus, kName, SD_BUS_CREDS_EXE, &creds) >= 0)
            sd_bus_creds_get_exe(creds, &exe);
        audit::event("bus-name-taken", { { "name", kName }, { "owner", exe } });
        sd_bus_creds_unref(creds);
        return nullptr;
    }
    return s;
}

int SecretService::onMessage(sd_bus_message *m, void *self, sd_bus_error *)
{
    return static_cast<SecretService *>(self)->dispatch(m);
}

int SecretService::dispatch(sd_bus_message *m)
{
    if (!sd_bus_message_is_method_call(m, nullptr, nullptr))
        return 0;
    const Target target = classify(sd_bus_message_get_path(m));
    if (target.node == Node::Unknown)
        return replyError(m, kErrNoSuchObject, "no such object");
    if (sd_bus_message_is_method_call(m, kIfIntrospectable, "Introspect"))
        return sd_bus_reply_method_return(m, "s", introspection(target.node));

    auto call = std::make_unique<Call>();
    call->ids.push_back(target.id);
    const char *iface = sd_bus_message_get_interface(m);
    const bool properties = iface && std::strcmp(iface, kIfProperties) == 0;
    auto is = [&](const char *i, const char *name) { return sd_bus_message_is_method_call(m, i, name) > 0; };
    const std::string own = sessionPath(sd_bus_message_get_sender(m));

    if (properties) {
        const char *propIface = nullptr, *name = "";
        const bool getAll = is(kIfProperties, "GetAll");
        const bool set = is(kIfProperties, "Set");
        if (!getAll && !set && !is(kIfProperties, "Get"))
            return replyError(m, kErrUnknownMethod, "unknown method");
        int r = getAll ? sd_bus_message_read(m, "s", &propIface) : sd_bus_message_read(m, "ss", &propIface, &name);
        if (r < 0)
            return replyError(m, kErrInvalidArgs, "invalid arguments");
        const std::string_view prop(name);
        const char *expected = target.node == Node::Service ? kIfService
                : target.node == Node::Collection           ? kIfCollection
                : target.node == Node::Item                 ? kIfItem
                                                            : kIfSession;
        if (std::strcmp(propIface, expected) != 0 && !(getAll && !*propIface)) {
            if (getAll)
                return sd_bus_reply_method_return(m, "a{sv}", 0);
            return replyError(m, kErrUnknownProperty, "no such property");
        }
        switch (target.node) {
        case Node::Service:
            if (set)
                return replyError(m, kErrReadOnly, "read-only property");
            if (getAll)
                return sd_bus_reply_method_return(m, "a{sv}", 1, "Collections", "ao", 1,
                                                  std::string(kCollection).c_str());
            if (prop == "Collections")
                return sd_bus_reply_method_return(m, "v", "ao", 1, std::string(kCollection).c_str());
            return replyError(m, kErrUnknownProperty, "no such property");
        case Node::Collection:
            if (set)
                return replyError(m, kErrReadOnly, "the collection cannot be changed");
            if (prop == "Label")
                return sd_bus_reply_method_return(m, "v", "s", kCollectionLabel);
            if (prop == "Created" || prop == "Modified")
                return sd_bus_reply_method_return(m, "v", "t", uint64_t{ 0 });
            if (!getAll && prop != "Items" && prop != "Locked")
                return replyError(m, kErrUnknownProperty, "no such property");
            call->kind = Kind::CollectionGet;
            call->getAll = getAll;
            call->property = name;
            return begin(m, std::move(call));
        case Node::Item:
            if (set) {
                if (prop == "Label") {
                    const char *label = nullptr;
                    if ((r = sd_bus_message_read(m, "v", "s", &label)) >= 0)
                        call->label = label;
                } else if (prop == "Attributes") {
                    r = sd_bus_message_enter_container(m, SD_BUS_TYPE_VARIANT, "a{ss}");
                    if (r >= 0 && (r = readAttributes(m, call->attributes)) >= 0)
                        r = sd_bus_message_exit_container(m);
                } else {
                    return replyError(m, isItemProperty(prop) ? kErrReadOnly : kErrUnknownProperty,
                                      "not a writable property");
                }
                if (r < 0)
                    return replyError(m, kErrInvalidArgs, "invalid value");
                call->kind = Kind::SetProperty;
                call->mask = prop == "Label" ? proto::kUpdateLabel : proto::kUpdateAttributes;
                return begin(m, std::move(call));
            }
            if (!getAll && !isItemProperty(prop))
                return replyError(m, kErrUnknownProperty, "no such property");
            call->kind = Kind::ItemGet;
            call->getAll = getAll;
            call->property = name;
            return begin(m, std::move(call));
        default:
            if (getAll)
                return sd_bus_reply_method_return(m, "a{sv}", 0);
            return replyError(m, kErrUnknownProperty, "no such property");
        }
    }

    switch (target.node) {
    case Node::Service:
        if (is(kIfService, "OpenSession")) {
            const char *algorithm = nullptr;
            if (sd_bus_message_read(m, "s", &algorithm) < 0 || sd_bus_message_skip(m, "v") < 0)
                return replyError(m, kErrInvalidArgs, "invalid arguments");
            if (std::strcmp(algorithm, "plain") != 0)
                return replyError(m, kErrNotSupported, "only the plain algorithm"); // libsecret falls back
            return sd_bus_reply_method_return(m, "vo", "s", "", own.c_str());
        }
        if (is(kIfService, "CreateCollection")) // never a new one: the one collection
            return sd_bus_reply_method_return(m, "oo", std::string(kCollection).c_str(), kNoPrompt);
        if (is(kIfService, "ReadAlias")) {
            const char *alias = nullptr;
            if (sd_bus_message_read(m, "s", &alias) < 0)
                return replyError(m, kErrInvalidArgs, "invalid arguments");
            const bool known = std::strcmp(alias, "default") == 0 || std::strcmp(alias, "login") == 0;
            return sd_bus_reply_method_return(m, "o", known ? std::string(kCollection).c_str() : "/");
        }
        if (is(kIfService, "SetAlias"))
            return replyError(m, kErrNotSupported, "aliases are fixed");
        if (is(kIfService, "SearchItems")) {
            if (readAttributes(m, call->attributes) < 0)
                return replyError(m, kErrInvalidArgs, "invalid arguments");
            call->kind = Kind::SearchItems;
            return begin(m, std::move(call));
        }
        if (is(kIfService, "Unlock") || is(kIfService, "Lock")) {
            if (readObjects(m, call->objects) < 0)
                return replyError(m, kErrInvalidArgs, "invalid arguments");
            call->kind = is(kIfService, "Unlock") ? Kind::Unlock : Kind::Lock;
            return begin(m, std::move(call));
        }
        if (is(kIfService, "GetSecrets")) {
            std::vector<std::string> items;
            const char *session = nullptr;
            if (readObjects(m, items) < 0 || sd_bus_message_read(m, "o", &session) < 0)
                return replyError(m, kErrInvalidArgs, "invalid arguments");
            if (own != session)
                return replyError(m, kErrNoSession, "not the caller's session");
            call->ids.clear();
            for (const std::string &i : items) {
                if (const Target t = classify(i); t.node == Node::Item)
                    call->ids.push_back(t.id); // anything else: not in the result
            }
            if (call->ids.empty())
                return sd_bus_reply_method_return(m, "a{o(oayays)}", 0);
            call->session = own;
            call->kind = Kind::GetSecrets;
            return begin(m, std::move(call));
        }
        break;
    case Node::Collection:
        if (is(kIfCollection, "Delete"))
            return replyError(m, kErrNotSupported, "the collection cannot be deleted");
        if (is(kIfCollection, "SearchItems")) {
            if (readAttributes(m, call->attributes) < 0)
                return replyError(m, kErrInvalidArgs, "invalid arguments");
            call->kind = Kind::CollectionSearch;
            return begin(m, std::move(call));
        }
        if (is(kIfCollection, "CreateItem")) {
            int r = sd_bus_message_enter_container(m, SD_BUS_TYPE_ARRAY, "{sv}");
            while (r >= 0 && (r = sd_bus_message_enter_container(m, SD_BUS_TYPE_DICT_ENTRY, "sv")) > 0) {
                const char *key = nullptr;
                if ((r = sd_bus_message_read(m, "s", &key)) < 0)
                    break;
                if (std::strcmp(key, "org.freedesktop.Secret.Item.Label") == 0) {
                    const char *label = nullptr;
                    r = sd_bus_message_read(m, "v", "s", &label);
                    if (r >= 0)
                        call->label = label;
                } else if (std::strcmp(key, "org.freedesktop.Secret.Item.Attributes") == 0) {
                    r = sd_bus_message_enter_container(m, SD_BUS_TYPE_VARIANT, "a{ss}");
                    if (r >= 0 && (r = readAttributes(m, call->attributes)) >= 0)
                        r = sd_bus_message_exit_container(m);
                } else {
                    r = sd_bus_message_skip(m, "v");
                }
                if (r >= 0)
                    r = sd_bus_message_exit_container(m);
            }
            if (r >= 0)
                r = sd_bus_message_exit_container(m);
            std::string session;
            int replace = 0;
            if (r < 0 || readSecret(m, session, call->value, call->contentType) < 0
                || sd_bus_message_read(m, "b", &replace) < 0)
                return replyError(m, kErrInvalidArgs, "invalid arguments");
            if (session != own)
                return replyError(m, kErrNoSession, "not the caller's session");
            if (call->value.size() > proto::kMaxValue)
                return replyError(m, kErrLimits, "the value is too large");
            call->replace = replace != 0;
            call->kind = Kind::CreateItem;
            return begin(m, std::move(call));
        }
        break;
    case Node::Item:
        if (is(kIfItem, "Delete")) {
            call->kind = Kind::Delete;
            return begin(m, std::move(call));
        }
        if (is(kIfItem, "GetSecret")) {
            const char *session = nullptr;
            if (sd_bus_message_read(m, "o", &session) < 0)
                return replyError(m, kErrInvalidArgs, "invalid arguments");
            if (own != session)
                return replyError(m, kErrNoSession, "not the caller's session");
            call->session = own;
            call->kind = Kind::GetSecret;
            return begin(m, std::move(call));
        }
        if (is(kIfItem, "SetSecret")) {
            std::string session;
            if (readSecret(m, session, call->value, call->contentType) < 0)
                return replyError(m, kErrInvalidArgs, "invalid arguments");
            if (session != own)
                return replyError(m, kErrNoSession, "not the caller's session");
            if (call->value.size() > proto::kMaxValue)
                return replyError(m, kErrLimits, "the value is too large");
            call->kind = Kind::SetSecret;
            return begin(m, std::move(call));
        }
        break;
    case Node::Session:
        if (is(kIfSession, "Close")) // nothing to close: a plain session holds no state
            return sd_bus_reply_method_return(m, "");
        break;
    default:
        break;
    }
    return replyError(m, kErrUnknownMethod, "unknown method");
}

// Who is calling, from the bus: its ProcessFD, never its ProcessID (S8).
int SecretService::begin(sd_bus_message *m, std::unique_ptr<Call> call)
{
    if (m_calls.size() >= kMaxCalls)
        return replyError(m, kErrLimits, "too many calls waiting");
    do
        m_next = (m_next + 1) & ~kConnBit;
    while (m_calls.contains(m_next | kConnBit));
    call->service = this;
    call->conn = m_next | kConnBit;
    call->message.reset(sd_bus_message_ref(m));
    sd_bus_slot *slot = nullptr;
    if (sd_bus_call_method_async(m_bus.get(), &slot, "org.freedesktop.DBus", "/org/freedesktop/DBus",
                                 "org.freedesktop.DBus", "GetConnectionCredentials", onCredentials, call.get(), "s",
                                 sd_bus_message_get_sender(m))
        < 0)
        return replyError(m, kErrFailed, "cannot identify the caller");
    call->credentials.reset(slot);
    m_calls.emplace(call->conn, std::move(call));
    return 1;
}

int SecretService::onCredentials(sd_bus_message *m, void *call, sd_bus_error *)
{
    Call &c = *static_cast<Call *>(call);
    c.service->identified(c, m);
    return 1;
}

void SecretService::identified(Call &c, sd_bus_message *credentials)
{
    uint32_t uid = UINT32_MAX;
    int fd = -1;
    int r = sd_bus_message_is_method_error(credentials, nullptr) ? -EINVAL : 0;
    if (r >= 0)
        r = sd_bus_message_enter_container(credentials, SD_BUS_TYPE_ARRAY, "{sv}");
    while (r >= 0 && (r = sd_bus_message_enter_container(credentials, SD_BUS_TYPE_DICT_ENTRY, "sv")) > 0) {
        const char *key = nullptr;
        if ((r = sd_bus_message_read(credentials, "s", &key)) < 0)
            break;
        if (std::strcmp(key, "UnixUserID") == 0)
            r = sd_bus_message_read(credentials, "v", "u", &uid);
        else if (std::strcmp(key, "ProcessFD") == 0)
            r = sd_bus_message_read(credentials, "v", "h", &fd);
        else
            r = sd_bus_message_skip(credentials, "v");
        if (r >= 0)
            r = sd_bus_message_exit_container(credentials);
    }
    if (r < 0 || fd < 0 || uid != geteuid()) {
        audit::event("refused", { { "reason", "unidentifiable" }, { "via", "bus" } });
        return fail(c, kErrAccessDenied, "the caller cannot be identified");
    }
    auto peer = identity::pidfdIdentity(Fd(fcntl(fd, F_DUPFD_CLOEXEC, 3)));
    if (!peer || peer->uid != geteuid()) {
        audit::event("refused", { { "reason", "unidentifiable" }, { "via", "bus" } });
        return fail(c, kErrAccessDenied, "the caller cannot be identified");
    }
    auto owner = identity::ownerId(*peer);
    if (!owner) {
        audit::event("refused", { { "reason", "owner" }, { "via", "bus" }, { "exe", peer->exe } });
        return fail(c, owner.error());
    }
    c.owner = std::move(*owner);
    c.exe = peer->exe;
    c.pid = static_cast<uint32_t>(peer->pid);
    c.uid = peer->uid;
    c.cgroupId = peer->cgroupId;
    c.inode = peer->inode;
    if (c.kind == Kind::GetSecret || c.kind == Kind::GetSecrets)
        c.sso = identity::cleanCheck(peer->pidfd.get(), peer->pid);
    c.credentials.reset();
    step(c);
}

// The call's next native request.
void SecretService::step(Call &c)
{
    using namespace proto;
    const SecretId id = c.at < c.ids.size() ? c.ids[c.at] : SecretId{};
    switch (c.kind) {
    case Kind::SearchItems:
    case Kind::CollectionSearch:
        return send(c, SearchRequest{ {}, c.attributeViews() });
    case Kind::CollectionGet:
        if (!c.getAll && c.property == "Locked")
            return send(c, StatusRequest{});
        return send(c, SearchRequest{});
    case Kind::GetSecrets:
    case Kind::GetSecret:
        if (c.haveItem)
            return send(c, GetRequest{ id });
        return send(c, ItemRequest{ id });
    case Kind::CreateItem:
        return send(c,
                    StoreRequest{ c.replace, kNativeCollection, c.label, c.attributeViews(), c.contentType, c.value });
    case Kind::SetSecret:
        return send(c, UpdateRequest{ id, kUpdateValue, {}, {}, c.contentType, c.value });
    case Kind::SetProperty:
        return send(c, UpdateRequest{ id, c.mask, c.label, c.attributeViews(), {}, {} });
    case Kind::Delete:
        return send(c, DeleteRequest{ id });
    case Kind::Unlock:
        return send(c, UnlockRequest{});
    case Kind::Lock:
        return send(c, LockRequest{});
    case Kind::ItemGet:
        return send(c, ItemRequest{ id });
    }
}

void SecretService::send(Call &c, const proto::Request &request)
{
    auto message = proto::encodeRequest(m_request, 1, request);
    if (!message)
        return fail(c, message.error());
    const proto::Peer peer{ c.owner, c.exe, c.pid, c.uid, c.cgroupId, {}, {}, c.inode, c.sso };
    auto forward = proto::encodeForward(m_forward, { c.conn, peer, *message });
    if (forward)
        m_toCore(*forward);
    wipe(m_request);
    wipe(m_forward);
    if (!forward)
        fail(c, forward.error());
}

void SecretService::back(uint32_t conn, ByteView reply)
{
    const auto it = m_calls.find(conn);
    if (it == m_calls.end())
        return;
    auto decoded = proto::decodeReply(reply);
    if (!decoded)
        return fail(*it->second, decoded.error());
    replied(*it->second, *decoded);
}

void SecretService::replied(Call &c, const proto::DecodedReply &reply)
{
    using namespace proto;
    if (reply.status) {
        // GetSecrets leaves out what it may not release (S7): an item gone, or a consent refused. A
        // cancelled unlock (the Item step) ends the whole call rather than asking again per item.
        const Errc code = reply.status->code;
        if (c.kind == Kind::GetSecrets && (code == Errc::NotFound || (c.haveItem && code == Errc::Policy))) {
            ++c.at;
            c.haveItem = false;
            if (c.at < c.ids.size())
                return step(c);
        } else {
            return fail(c, *reply.status);
        }
    } else if ((c.kind == Kind::GetSecrets || c.kind == Kind::GetSecret) && !c.haveItem) {
        c.contentType = std::get<ItemReply>(reply.body).item.contentType;
        c.haveItem = true;
        return step(c);
    } else if (c.kind == Kind::GetSecrets) {
        const ByteView value = std::get<GetReply>(reply.body).value;
        c.released.push_back({ c.ids[c.at], c.contentType, Bytes(value.begin(), value.end()) });
        ++c.at;
        c.haveItem = false;
        if (c.at < c.ids.size())
            return step(c);
    }

    sd_bus_message *out = nullptr;
    int r = sd_bus_message_new_method_return(c.message.get(), &out);
    Message answer(out);
    switch (c.kind) {
    case Kind::SearchItems:
        if (r >= 0 && (r = appendItemPaths(out, std::get<SearchReply>(reply.body).items)) >= 0)
            r = sd_bus_message_append(out, "ao", 0); // nothing is ever locked once listed: the vault is open
        break;
    case Kind::CollectionSearch:
        if (r >= 0)
            r = appendItemPaths(out, std::get<SearchReply>(reply.body).items);
        break;
    case Kind::CollectionGet:
        if (r < 0)
            break;
        if (!c.getAll && c.property == "Locked") {
            r = sd_bus_message_append(out, "v", "b", std::get<StatusReply>(reply.body).locked ? 1 : 0);
        } else if (!c.getAll) {
            if ((r = sd_bus_message_open_container(out, SD_BUS_TYPE_VARIANT, "ao")) >= 0
                && (r = appendItemPaths(out, std::get<SearchReply>(reply.body).items)) >= 0)
                r = sd_bus_message_close_container(out);
        } else {
            r = sd_bus_message_open_container(out, SD_BUS_TYPE_ARRAY, "{sv}");
            if (r >= 0 && (r = sd_bus_message_open_container(out, SD_BUS_TYPE_DICT_ENTRY, "sv")) >= 0
                && (r = sd_bus_message_append(out, "s", "Items")) >= 0
                && (r = sd_bus_message_open_container(out, SD_BUS_TYPE_VARIANT, "ao")) >= 0
                && (r = appendItemPaths(out, std::get<SearchReply>(reply.body).items)) >= 0
                && (r = sd_bus_message_close_container(out)) >= 0)
                r = sd_bus_message_close_container(out);
            if (r >= 0)
                r = sd_bus_message_append(out, "{sv}{sv}{sv}{sv}", "Label", "s", kCollectionLabel, "Locked", "b", 0,
                                          "Created", "t", uint64_t{ 0 }, "Modified", "t", uint64_t{ 0 });
            if (r >= 0)
                r = sd_bus_message_close_container(out);
        }
        break;
    case Kind::GetSecrets:
        r = r < 0 ? r : sd_bus_message_open_container(out, SD_BUS_TYPE_ARRAY, "{o(oayays)}");
        for (const Call::Released &s : c.released) {
            if (r < 0 || (r = sd_bus_message_open_container(out, SD_BUS_TYPE_DICT_ENTRY, "o(oayays)")) < 0
                || (r = sd_bus_message_append_basic(out, SD_BUS_TYPE_OBJECT_PATH, itemPath(s.id).c_str())) < 0
                || (r = appendSecret(out, c.session, s.value, s.contentType)) < 0)
                break;
            r = sd_bus_message_close_container(out);
        }
        if (r >= 0)
            r = sd_bus_message_close_container(out);
        break;
    case Kind::GetSecret:
        if (r >= 0)
            r = appendSecret(out, c.session, std::get<GetReply>(reply.body).value, c.contentType);
        break;
    case Kind::CreateItem:
        if (r >= 0)
            r = sd_bus_message_append(out, "oo", itemPath(std::get<StoreReply>(reply.body).id).c_str(), kNoPrompt);
        break;
    case Kind::SetSecret:
    case Kind::SetProperty:
        break;
    case Kind::Delete:
        if (r >= 0)
            r = sd_bus_message_append(out, "o", kNoPrompt);
        break;
    case Kind::Unlock:
    case Kind::Lock:
        if (r >= 0 && (r = appendObjects(out, c.objects)) >= 0)
            r = sd_bus_message_append(out, "o", kNoPrompt);
        break;
    case Kind::ItemGet: {
        const ItemInfo &item = std::get<ItemReply>(reply.body).item;
        if (r < 0)
            break;
        if (!c.getAll) {
            r = appendItemProperty(out, item, c.property);
            break;
        }
        r = sd_bus_message_open_container(out, SD_BUS_TYPE_ARRAY, "{sv}");
        for (const char *name : { "Locked", "Attributes", "Label", "Created", "Modified" }) {
            if (r < 0 || (r = sd_bus_message_open_container(out, SD_BUS_TYPE_DICT_ENTRY, "sv")) < 0
                || (r = sd_bus_message_append(out, "s", name)) < 0 || (r = appendItemProperty(out, item, name)) < 0)
                break;
            r = sd_bus_message_close_container(out);
        }
        if (r >= 0)
            r = sd_bus_message_close_container(out);
        break;
    }
    }
    if (r < 0)
        return fail(c, kErrFailed, "the reply could not be built");
    finish(c, std::move(answer));
}

void SecretService::finish(Call &c, Message reply)
{
    sd_bus_send(m_bus.get(), reply.get(), nullptr);
    m_calls.erase(c.conn);
}

void SecretService::fail(Call &c, const Error &error)
{
    fail(c, errorName(error.code), errorText(error.code));
}

void SecretService::fail(Call &c, const char *name, const char *text)
{
    sd_bus_reply_method_errorf(c.message.get(), name, "%s", text);
    m_calls.erase(c.conn);
}

} // namespace bsecret::broker
