// SPDX-License-Identifier: GPL-3.0-or-later
// The Secret Service shim's D-Bus side, without its logic (docs/secret-service.md): the names, the object
// paths, the fixed introspection, and the API's types read from and written to sd-bus messages. The
// int functions follow sd-bus: a negative value is -errno.
#pragma once

#include "base/Bytes.hpp"
#include "base/Error.hpp"
#include "proto/Native.hpp"

#include <string>
#include <string_view>
#include <systemd/sd-bus.h>
#include <utility>
#include <vector>

namespace bsecret::broker::dbus {

inline constexpr const char *kName = "org.freedesktop.secrets";
inline constexpr const char *kService = "/org/freedesktop/secrets";
inline constexpr std::string_view kCollection = "/org/freedesktop/secrets/collection/default";
inline constexpr const char *kSessions = "/org/freedesktop/secrets/session";
inline constexpr const char *kNoPrompt = "/";
inline constexpr std::string_view kNativeCollection = "default"; // where items made over D-Bus are stored
inline constexpr const char *kCollectionLabel = "Default";

inline constexpr const char *kIfService = "org.freedesktop.Secret.Service";
inline constexpr const char *kIfCollection = "org.freedesktop.Secret.Collection";
inline constexpr const char *kIfItem = "org.freedesktop.Secret.Item";
inline constexpr const char *kIfSession = "org.freedesktop.Secret.Session";
inline constexpr const char *kIfProperties = "org.freedesktop.DBus.Properties";
inline constexpr const char *kIfIntrospectable = "org.freedesktop.DBus.Introspectable";

inline constexpr const char *kErrNoSuchObject = "org.freedesktop.Secret.Error.NoSuchObject";
inline constexpr const char *kErrNoSession = "org.freedesktop.Secret.Error.NoSession";
inline constexpr const char *kErrNotSupported = "org.freedesktop.DBus.Error.NotSupported";
inline constexpr const char *kErrAccessDenied = "org.freedesktop.DBus.Error.AccessDenied";
inline constexpr const char *kErrLimits = "org.freedesktop.DBus.Error.LimitsExceeded";
inline constexpr const char *kErrInvalidArgs = "org.freedesktop.DBus.Error.InvalidArgs";
inline constexpr const char *kErrFailed = "org.freedesktop.DBus.Error.Failed";
inline constexpr const char *kErrUnknownMethod = "org.freedesktop.DBus.Error.UnknownMethod";
inline constexpr const char *kErrUnknownProperty = "org.freedesktop.DBus.Error.UnknownProperty";
inline constexpr const char *kErrReadOnly = "org.freedesktop.DBus.Error.PropertyReadOnly";

enum class Node { Service, Collection, Item, Session, Unknown };

struct Target
{
    Node node = Node::Unknown;
    proto::SecretId id{};
};

// The path's object: the service, the one collection (and its aliases), one of the items (by id), a
// session; anything else is Unknown.
Target classify(std::string_view path);
std::string itemPath(const proto::SecretId &id);
// The caller's session path: a plain session holds nothing, so its path just names the caller.
std::string sessionPath(const char *sender);
// The D-Bus error a native refusal becomes.
const char *errorName(Errc code);
const char *introspection(Node node);
bool isItemProperty(std::string_view name);

// a{ss}, ao, and a Secret struct (session, parameters, value, content type).
int readAttributes(sd_bus_message *m, std::vector<std::pair<std::string, std::string>> &out);
int readObjects(sd_bus_message *m, std::vector<std::string> &out);
int readSecret(sd_bus_message *m, std::string &session, Bytes &value, std::string &contentType);
// One item property as a variant; the items' paths (ao); objects (ao); a Secret struct.
int appendItemProperty(sd_bus_message *m, const proto::ItemInfo &item, std::string_view name);
int appendItemPaths(sd_bus_message *m, const std::vector<proto::ItemInfo> &items);
int appendObjects(sd_bus_message *m, const std::vector<std::string> &objects);
int appendSecret(sd_bus_message *m, const std::string &session, ByteView value, std::string_view contentType);
// Answers m with an error; returns 1 (handled), for the message handler to return.
int replyError(sd_bus_message *m, const char *name, const char *text);

} // namespace bsecret::broker::dbus
