// SPDX-License-Identifier: GPL-3.0-or-later
#include "SecretServiceWire.hpp"

#include <cstdlib>
#include <cstring>
#include <optional>

namespace bsecret::broker::dbus {

namespace {

std::optional<proto::SecretId> parseId(std::string_view hex)
{
    proto::SecretId id;
    if (hex.size() != 2 * id.size())
        return std::nullopt;
    auto digit = [](char c) -> int {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        return -1;
    };
    for (size_t i = 0; i < id.size(); ++i) {
        const int hi = digit(hex[2 * i]), lo = digit(hex[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return std::nullopt;
        id[i] = static_cast<uint8_t>(hi << 4 | lo);
    }
    return id;
}

int appendString(sd_bus_message *m, std::string_view s)
{
    return sd_bus_message_append_basic(m, SD_BUS_TYPE_STRING, std::string(s).c_str());
}

constexpr const char *kIntrospectService = R"xml(<node>
 <interface name="org.freedesktop.Secret.Service">
  <method name="OpenSession"><arg type="s" direction="in"/><arg type="v" direction="in"/><arg type="v" direction="out"/><arg type="o" direction="out"/></method>
  <method name="CreateCollection"><arg type="a{sv}" direction="in"/><arg type="s" direction="in"/><arg type="o" direction="out"/><arg type="o" direction="out"/></method>
  <method name="SearchItems"><arg type="a{ss}" direction="in"/><arg type="ao" direction="out"/><arg type="ao" direction="out"/></method>
  <method name="Unlock"><arg type="ao" direction="in"/><arg type="ao" direction="out"/><arg type="o" direction="out"/></method>
  <method name="Lock"><arg type="ao" direction="in"/><arg type="ao" direction="out"/><arg type="o" direction="out"/></method>
  <method name="GetSecrets"><arg type="ao" direction="in"/><arg type="o" direction="in"/><arg type="a{o(oayays)}" direction="out"/></method>
  <method name="ReadAlias"><arg type="s" direction="in"/><arg type="o" direction="out"/></method>
  <method name="SetAlias"><arg type="s" direction="in"/><arg type="o" direction="in"/></method>
  <property name="Collections" type="ao" access="read"/>
 </interface>
</node>)xml";
constexpr const char *kIntrospectCollection = R"xml(<node>
 <interface name="org.freedesktop.Secret.Collection">
  <method name="Delete"><arg type="o" direction="out"/></method>
  <method name="SearchItems"><arg type="a{ss}" direction="in"/><arg type="ao" direction="out"/></method>
  <method name="CreateItem"><arg type="a{sv}" direction="in"/><arg type="(oayays)" direction="in"/><arg type="b" direction="in"/><arg type="o" direction="out"/><arg type="o" direction="out"/></method>
  <property name="Items" type="ao" access="read"/>
  <property name="Label" type="s" access="read"/>
  <property name="Locked" type="b" access="read"/>
  <property name="Created" type="t" access="read"/>
  <property name="Modified" type="t" access="read"/>
 </interface>
</node>)xml";
constexpr const char *kIntrospectItem = R"xml(<node>
 <interface name="org.freedesktop.Secret.Item">
  <method name="Delete"><arg type="o" direction="out"/></method>
  <method name="GetSecret"><arg type="o" direction="in"/><arg type="(oayays)" direction="out"/></method>
  <method name="SetSecret"><arg type="(oayays)" direction="in"/></method>
  <property name="Locked" type="b" access="read"/>
  <property name="Attributes" type="a{ss}" access="readwrite"/>
  <property name="Label" type="s" access="readwrite"/>
  <property name="Created" type="t" access="read"/>
  <property name="Modified" type="t" access="read"/>
 </interface>
</node>)xml";
constexpr const char *kIntrospectSession = R"xml(<node>
 <interface name="org.freedesktop.Secret.Session"><method name="Close"/></interface>
</node>)xml";

} // namespace

std::string itemPath(const proto::SecretId &id)
{
    std::string p(kCollection);
    p.push_back('/');
    for (uint8_t b : id) {
        p.push_back("0123456789abcdef"[b >> 4]);
        p.push_back("0123456789abcdef"[b & 15]);
    }
    return p;
}

Target classify(std::string_view path)
{
    if (path == kService)
        return { Node::Service, {} };
    if (path == kCollection || path == "/org/freedesktop/secrets/aliases/default"
        || path == "/org/freedesktop/secrets/aliases/login")
        return { Node::Collection, {} };
    if (path.starts_with(kCollection) && path.size() > kCollection.size() && path[kCollection.size()] == '/') {
        if (auto id = parseId(path.substr(kCollection.size() + 1)))
            return { Node::Item, *id };
    }
    if (path.starts_with(std::string_view(kSessions)) && path.size() > std::strlen(kSessions) + 1
        && path[std::strlen(kSessions)] == '/')
        return { Node::Session, {} };
    return {};
}

std::string sessionPath(const char *sender)
{
    char *path = nullptr;
    if (!sender || sd_bus_path_encode(kSessions, sender, &path) < 0)
        return {};
    std::string p(path);
    std::free(path);
    return p;
}

const char *errorName(Errc code)
{
    switch (code) {
    case Errc::NotFound:
        return kErrNoSuchObject;
    case Errc::Policy:
        return kErrAccessDenied;
    case Errc::TooLarge:
        return kErrLimits;
    case Errc::Malformed:
        return kErrInvalidArgs;
    default:
        return kErrFailed;
    }
}

const char *introspection(Node node)
{
    switch (node) {
    case Node::Service:
        return kIntrospectService;
    case Node::Collection:
        return kIntrospectCollection;
    case Node::Item:
        return kIntrospectItem;
    default:
        return kIntrospectSession;
    }
}

bool isItemProperty(std::string_view name)
{
    return name == "Locked" || name == "Attributes" || name == "Label" || name == "Created" || name == "Modified";
}

int readAttributes(sd_bus_message *m, std::vector<std::pair<std::string, std::string>> &out)
{
    int r = sd_bus_message_enter_container(m, SD_BUS_TYPE_ARRAY, "{ss}");
    while (r >= 0 && (r = sd_bus_message_enter_container(m, SD_BUS_TYPE_DICT_ENTRY, "ss")) > 0) {
        const char *name = nullptr, *value = nullptr;
        if ((r = sd_bus_message_read(m, "ss", &name, &value)) < 0)
            return r;
        out.emplace_back(name, value);
        r = sd_bus_message_exit_container(m);
    }
    return r < 0 ? r : sd_bus_message_exit_container(m);
}

int readObjects(sd_bus_message *m, std::vector<std::string> &out)
{
    int r = sd_bus_message_enter_container(m, SD_BUS_TYPE_ARRAY, "o");
    const char *path = nullptr;
    while (r >= 0 && (r = sd_bus_message_read_basic(m, SD_BUS_TYPE_OBJECT_PATH, &path)) > 0)
        out.emplace_back(path);
    return r < 0 ? r : sd_bus_message_exit_container(m);
}

// A Secret struct (session, parameters, value, content type).
int readSecret(sd_bus_message *m, std::string &session, Bytes &value, std::string &contentType)
{
    const char *s = nullptr, *type = nullptr;
    const void *params = nullptr, *data = nullptr;
    size_t paramsSize = 0, size = 0;
    int r = sd_bus_message_enter_container(m, SD_BUS_TYPE_STRUCT, "oayays");
    if (r < 0 || (r = sd_bus_message_read_basic(m, SD_BUS_TYPE_OBJECT_PATH, &s)) < 0
        || (r = sd_bus_message_read_array(m, 'y', &params, &paramsSize)) < 0
        || (r = sd_bus_message_read_array(m, 'y', &data, &size)) < 0
        || (r = sd_bus_message_read_basic(m, SD_BUS_TYPE_STRING, &type)) < 0)
        return r;
    session = s;
    const auto *bytes = static_cast<const uint8_t *>(data);
    value.assign(bytes, bytes + size);
    contentType = type;
    return sd_bus_message_exit_container(m);
}

// The value of one item property, as a variant.
int appendItemProperty(sd_bus_message *m, const proto::ItemInfo &item, std::string_view name)
{
    if (name == "Locked")
        return sd_bus_message_append(m, "v", "b", 0); // the core answered: the vault is open
    if (name == "Label") {
        int r = sd_bus_message_open_container(m, SD_BUS_TYPE_VARIANT, "s");
        return r < 0 ? r : (r = appendString(m, item.label)) < 0 ? r : sd_bus_message_close_container(m);
    }
    if (name == "Created")
        return sd_bus_message_append(m, "v", "t", item.created);
    if (name == "Modified")
        return sd_bus_message_append(m, "v", "t", item.modified);
    int r = sd_bus_message_open_container(m, SD_BUS_TYPE_VARIANT, "a{ss}");
    if (r >= 0)
        r = sd_bus_message_open_container(m, SD_BUS_TYPE_ARRAY, "{ss}");
    for (const proto::Attribute &a : item.attributes) {
        if (r < 0 || (r = sd_bus_message_open_container(m, SD_BUS_TYPE_DICT_ENTRY, "ss")) < 0
            || (r = appendString(m, a.name)) < 0 || (r = appendString(m, a.value)) < 0
            || (r = sd_bus_message_close_container(m)) < 0)
            return r;
    }
    if (r >= 0)
        r = sd_bus_message_close_container(m);
    return r < 0 ? r : sd_bus_message_close_container(m);
}

int appendItemPaths(sd_bus_message *m, const std::vector<proto::ItemInfo> &items)
{
    int r = sd_bus_message_open_container(m, SD_BUS_TYPE_ARRAY, "o");
    for (const proto::ItemInfo &i : items) {
        if (r < 0 || (r = sd_bus_message_append_basic(m, SD_BUS_TYPE_OBJECT_PATH, itemPath(i.id).c_str())) < 0)
            return r;
    }
    return r < 0 ? r : sd_bus_message_close_container(m);
}

int appendObjects(sd_bus_message *m, const std::vector<std::string> &objects)
{
    int r = sd_bus_message_open_container(m, SD_BUS_TYPE_ARRAY, "o");
    for (const std::string &o : objects) {
        if (r < 0 || (r = sd_bus_message_append_basic(m, SD_BUS_TYPE_OBJECT_PATH, o.c_str())) < 0)
            return r;
    }
    return r < 0 ? r : sd_bus_message_close_container(m);
}

int appendSecret(sd_bus_message *m, const std::string &session, ByteView value, std::string_view contentType)
{
    int r = sd_bus_message_open_container(m, SD_BUS_TYPE_STRUCT, "oayays");
    if (r < 0 || (r = sd_bus_message_append_basic(m, SD_BUS_TYPE_OBJECT_PATH, session.c_str())) < 0
        || (r = sd_bus_message_append_array(m, 'y', nullptr, 0)) < 0
        || (r = sd_bus_message_append_array(m, 'y', value.data(), value.size())) < 0
        || (r = appendString(m, contentType)) < 0)
        return r;
    return sd_bus_message_close_container(m);
}

// sd-bus answers itself (UnknownMethod) for anything a handler leaves.
int replyError(sd_bus_message *m, const char *name, const char *text)
{
    sd_bus_reply_method_errorf(m, name, "%s", text);
    return 1;
}

} // namespace bsecret::broker::dbus
