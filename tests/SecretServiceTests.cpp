// SPDX-License-Identifier: GPL-3.0-or-later
// The Secret Service shim (docs/secret-service.md) end to end: a private session bus with this build
// tree's bus config (the one startbqs gives B.QS's bus), the real core and broker on it with a fake B.QS
// (tests/ServiceHarness.hpp), and as clients secret-tool, a copy of it at another path (another program
// to B.Secret), dbus-monitor, and this test itself through sd-bus. Skipped without dbus-daemon or
// secret-tool. BSECRET_TEST_CORE overrides the core's path, BSECRET_TEST_BUS_CONFIG the bus config's.
#include "ServiceHarness.hpp"
#include "identity/Clean.hpp"

#include <csignal>
#include <map>
#include <sys/syscall.h>
#include <systemd/sd-bus.h>

using namespace bsecret;
using namespace bsecret::proto;
using namespace bsecret::test;

namespace {

constexpr const char *kName = "org.freedesktop.secrets";
constexpr const char *kService = "/org/freedesktop/secrets";
constexpr const char *kCollection = "/org/freedesktop/secrets/collection/default";
constexpr const char *kIfService = "org.freedesktop.Secret.Service";
constexpr const char *kIfCollection = "org.freedesktop.Secret.Collection";
constexpr const char *kIfItem = "org.freedesktop.Secret.Item";
constexpr const char *kIfProperties = "org.freedesktop.DBus.Properties";

bool found(std::string_view path)
{
    return !path.empty() && !path.ends_with("-NOTFOUND");
}
const bool kNoTools = !found(BSECRET_TEST_DBUS_DAEMON) || !found(BSECRET_TEST_SECRET_TOOL);

std::string busConfig()
{
    const char *env = std::getenv("BSECRET_TEST_BUS_CONFIG");
    return env ? env : BSECRET_TEST_BUS_CONFIG;
}

std::string secretTool()
{
    return std::filesystem::canonical(BSECRET_TEST_SECRET_TOOL);
}

// A private session bus with B.Secret's config, as dbus-run-session would start it for B.QS. Nothing
// from the test's environment: no transient or per-user service directories.
struct SessionBus
{
    pid_t pid = -1;
    std::string address;

    SessionBus()
    {
        int out[2];
        REQUIRE(pipe2(out, O_CLOEXEC) == 0);
        std::string daemon = BSECRET_TEST_DBUS_DAEMON, config = "--config-file=" + busConfig();
        std::string nofork = "--nofork", print = "--print-address=1";
        char *argv[] = { daemon.data(), config.data(), nofork.data(), print.data(), nullptr };
        char *envp[] = { nullptr };
        posix_spawn_file_actions_t actions;
        posix_spawn_file_actions_init(&actions);
        posix_spawn_file_actions_adddup2(&actions, out[1], 1);
        const int rc = posix_spawn(&pid, daemon.c_str(), &actions, nullptr, argv, envp);
        posix_spawn_file_actions_destroy(&actions);
        ::close(out[1]);
        REQUIRE(rc == 0);
        char c;
        while (read(out[0], &c, 1) == 1 && c != '\n')
            address.push_back(c);
        ::close(out[0]);
        REQUIRE(address.starts_with("unix:"));
    }
    SessionBus(const SessionBus &) = delete;
    SessionBus &operator=(const SessionBus &) = delete;
    ~SessionBus()
    {
        kill(pid, SIGTERM);
        waitpid(pid, nullptr, 0);
    }
    std::string env() const { return "DBUS_SESSION_BUS_ADDRESS=" + address; }
};

// One call's outcome: the reply, or the error's name.
struct BusAnswer
{
    std::unique_ptr<sd_bus_message, decltype(&sd_bus_message_unref)> reply{ nullptr, sd_bus_message_unref };
    std::string error;
    sd_bus_message *get() const { return reply.get(); }
};

// This test as a client of the shim, through sd-bus.
struct Client
{
    sd_bus *bus = nullptr;

    explicit Client(const std::string &address)
    {
        REQUIRE(sd_bus_new(&bus) >= 0);
        REQUIRE(sd_bus_set_address(bus, address.c_str()) >= 0);
        REQUIRE(sd_bus_set_bus_client(bus, 1) >= 0);
        REQUIRE(sd_bus_start(bus) >= 0);
    }
    Client(const Client &) = delete;
    Client &operator=(const Client &) = delete;
    ~Client() { sd_bus_flush_close_unref(bus); }

    sd_bus_message *message(const char *destination, const char *path, const char *iface, const char *member)
    {
        sd_bus_message *m = nullptr;
        REQUIRE(sd_bus_message_new_method_call(bus, &m, destination, path, iface, member) >= 0);
        return m;
    }
    BusAnswer send(sd_bus_message *m)
    {
        sd_bus_error error{}; // = SD_BUS_ERROR_NULL, without its C compound literal
        sd_bus_message *reply = nullptr;
        BusAnswer a;
        if (sd_bus_call(bus, m, 0, &error, &reply) < 0)
            a.error = error.name ? error.name : "?";
        a.reply.reset(reply);
        sd_bus_error_free(&error);
        sd_bus_message_unref(m);
        return a;
    }
    template <typename... A>
    BusAnswer call(const char *path, const char *iface, const char *member, const char *types = nullptr, A... args)
    {
        sd_bus_message *m = message(kName, path, iface, member);
        if (types)
            REQUIRE(sd_bus_message_append(m, types, args...) >= 0);
        return send(m);
    }
    template <typename... A>
    BusAnswer callBus(const char *iface, const char *member, const char *types, A... args)
    {
        sd_bus_message *m = message("org.freedesktop.DBus", "/org/freedesktop/DBus", iface, member);
        REQUIRE(sd_bus_message_append(m, types, args...) >= 0);
        return send(m);
    }
    std::string unique() const
    {
        const char *name = nullptr;
        REQUIRE(sd_bus_get_unique_name(bus, &name) >= 0);
        return name;
    }
};

bool waitForName(const std::string &address)
{
    Client c(address);
    return waitFor([&] { return c.callBus("org.freedesktop.DBus", "GetNameOwner", "s", kName).error.empty(); });
}

// The core and broker on bus, a vault with the recovery key and a passphrase.
struct Shim
{
    SessionBus bus;
    std::unique_ptr<Service> service;

    Shim() : service(std::make_unique<Service>(true, std::vector<std::string>{ bus.env() }))
    {
        REQUIRE(waitForName(bus.address));
    }
    Run tool(const std::string &exe, std::vector<std::string> args, std::string_view input = {})
    {
        return runProgram(exe, std::move(args), { bus.env(), "HOME=" + service->root }, input);
    }
};

void appendSecret(sd_bus_message *m, const std::string &session, std::string_view value, const char *type)
{
    REQUIRE(sd_bus_message_open_container(m, SD_BUS_TYPE_STRUCT, "oayays") >= 0);
    REQUIRE(sd_bus_message_append_basic(m, SD_BUS_TYPE_OBJECT_PATH, session.c_str()) >= 0);
    REQUIRE(sd_bus_message_append_array(m, 'y', nullptr, 0) >= 0);
    REQUIRE(sd_bus_message_append_array(m, 'y', value.data(), value.size()) >= 0);
    REQUIRE(sd_bus_message_append_basic(m, SD_BUS_TYPE_STRING, type) >= 0);
    REQUIRE(sd_bus_message_close_container(m) >= 0);
}

std::string readPath(sd_bus_message *m)
{
    const char *path = nullptr;
    REQUIRE(sd_bus_message_read(m, "o", &path) >= 0);
    return path;
}

// A Secret struct: its value and content type.
std::pair<std::string, std::string> readSecret(sd_bus_message *m)
{
    const char *session = nullptr, *type = nullptr;
    const void *params = nullptr, *value = nullptr;
    size_t paramsSize = 0, size = 0;
    REQUIRE(sd_bus_message_enter_container(m, SD_BUS_TYPE_STRUCT, "oayays") >= 0);
    REQUIRE(sd_bus_message_read(m, "o", &session) >= 0);
    REQUIRE(sd_bus_message_read_array(m, 'y', &params, &paramsSize) >= 0);
    REQUIRE(sd_bus_message_read_array(m, 'y', &value, &size) >= 0);
    REQUIRE(sd_bus_message_read(m, "s", &type) >= 0);
    REQUIRE(sd_bus_message_exit_container(m) >= 0);
    CHECK(paramsSize == 0);
    return { std::string(static_cast<const char *>(value), size), type };
}

} // namespace

TEST_CASE("B.QS's bus without bsecretd: org.freedesktop.secrets starts nothing, and nobody may monitor"
          * doctest::skip(kNoTools))
{
    SessionBus bus;
    Client c(bus.address);
    const auto t0 = std::chrono::steady_clock::now();
    const BusAnswer start = c.callBus("org.freedesktop.DBus", "StartServiceByName", "su", kName, 0u);
    CHECK(start.error == "org.freedesktop.DBus.Error.Spawn.ChildExited"); // B.Secret's /bin/false
    CHECK(std::chrono::steady_clock::now() - t0 < 5s); // at once, not the 25 s activation timeout
    CHECK(c.callBus("org.freedesktop.DBus.Monitoring", "BecomeMonitor", "asu", 0, 0u).error
          == "org.freedesktop.DBus.Error.AccessDenied");
}

TEST_CASE("secret-tool against B.Secret: store, lookup with consent, search, clear; plain session"
          * doctest::skip(kNoTools))
{
    Shim shim;
    Service &s = *shim.service;
    const std::string tool = secretTool();

    s.bqs->answer({ pin(s.vault->recoveryText) });
    Run r = shim.tool(tool, { "store", "--label=probe", "service", "probe", "user", "u1" }, "pw-one");
    CHECK(r.status == 0);
    CHECK(r.err.empty());
    auto seen = s.bqs->seen(2);
    REQUIRE(seen.size() == 2);
    CHECK(seen[0].type == kUnlockPrompt);
    CHECK(seen[1].type == kStateNote);

    // Stored under the program's own owner id: secret-tool's executable, from the bus's ProcessFD.
    const vault::Vault v = s.vault->reopen();
    REQUIRE(v.entries.size() == 1);
    CHECK(v.entries[0].owner == bytesOf("exe:" + tool));
    CHECK(v.entries[0].collection == "default");
    CHECK(v.entries[0].label == "probe");
    CHECK(v.entries[0].contentType == "text/plain");

    s.bqs->clear();
    s.bqs->answer({ consent(Consent::AllowOnce) });
    r = shim.tool(tool, { "lookup", "service", "probe", "user", "u1" });
    CHECK(r.status == 0);
    CHECK(r.out == "pw-one");
    seen = s.bqs->seen(1);
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].type == kConsentPrompt);
    CHECK(seen[0].exe == tool);
    CHECK(seen[0].label == "probe");

    // A second store with the same attributes replaces the first (secret-tool asks replace = true).
    r = shim.tool(tool, { "store", "--label=probe 2", "service", "probe", "user", "u1" }, "pw-two");
    CHECK(r.status == 0);
    CHECK(s.vault->reopen().entries.size() == 1);

    // secret-tool search loads each secret twice (GetSecrets, then Item.GetSecret, as measured against
    // gnome-keyring): two consent prompts when the answer is "allow once".
    s.bqs->clear();
    s.bqs->answer({ consent(Consent::AllowOnce), consent(Consent::AllowOnce) });
    r = shim.tool(tool, { "search", "--all", "service", "probe" });
    INFO("out: ", r.out, " err: ", r.err);
    CHECK(r.status == 0);
    CHECK((r.out + r.err).find("secret = pw-two") != std::string::npos);
    CHECK((r.out + r.err).find("label = probe 2") != std::string::npos);
    CHECK(s.bqs->seen(2).size() == 2);

    r = shim.tool(tool, { "clear", "service", "probe" });
    CHECK(r.status == 0);
    CHECK(s.vault->reopen().entries.empty());
    s.bqs->clear();
    r = shim.tool(tool, { "lookup", "service", "probe" });
    CHECK(r.out.empty());
    CHECK(s.bqs->seen().empty()); // nothing to consent to
}

TEST_CASE("Acceptance: secret-tool and a copy at another path cannot see each other's items" * doctest::skip(kNoTools))
{
    Shim shim;
    Service &s = *shim.service;
    const std::string a = secretTool();
    const std::string b = s.root + "/other/secret-tool";
    std::filesystem::create_directories(s.root + "/other");
    std::filesystem::copy_file(a, b);

    s.bqs->answer({ pin(s.vault->recoveryText) });
    CHECK(shim.tool(a, { "store", "--label=token", "service", "x" }, "a-token").status == 0);
    CHECK(shim.tool(b, { "store", "--label=token", "service", "x" }, "b-token").status == 0);
    CHECK(s.vault->reopen().entries.size() == 2); // the same attributes, but two programs: no replace

    // Each gets its own value, after a consent prompt that names the program asking.
    s.bqs->clear();
    s.bqs->answer({ consent(Consent::AllowOnce), consent(Consent::AllowOnce) });
    Run r = shim.tool(b, { "lookup", "service", "x" });
    CHECK(r.out == "b-token");
    r = shim.tool(a, { "lookup", "service", "x" });
    CHECK(r.out == "a-token");
    auto seen = s.bqs->seen(2);
    REQUIRE(seen.size() == 2);
    CHECK(seen[0].exe == b);
    CHECK(seen[1].exe == a);

    // B's search finds only B's item; B's clear deletes only B's; A's is still there.
    s.bqs->clear();
    s.bqs->answer({ consent(Consent::AllowOnce), consent(Consent::AllowOnce) });
    r = shim.tool(b, { "search", "--all", "service", "x" });
    INFO("out: ", r.out, " err: ", r.err);
    CHECK((r.out + r.err).find("b-token") != std::string::npos);
    CHECK((r.out + r.err).find("a-token") == std::string::npos);
    seen = s.bqs->seen(2);
    REQUIRE(seen.size() == 2); // B's own item only, loaded twice by secret-tool
    CHECK(seen[0].exe == b);
    CHECK(seen[1].exe == b);
    CHECK(shim.tool(b, { "clear", "service", "x" }).status == 0);
    const vault::Vault v = s.vault->reopen();
    REQUIRE(v.entries.size() == 1);
    CHECK(v.entries[0].owner == bytesOf("exe:" + a));
    s.bqs->clear();
    r = shim.tool(b, { "lookup", "service", "x" });
    CHECK(r.out.empty());
    CHECK(s.bqs->seen().empty()); // A's item: not found, no prompt

    // A refused release prints nothing.
    s.bqs->answer({ consent(Consent::Deny) });
    r = shim.tool(a, { "lookup", "service", "x" });
    CHECK(r.out.empty());
}

TEST_CASE("A lookup's secret is invisible to dbus-monitor on B.QS's bus" * doctest::skip(kNoTools))
{
    if (!found(BSECRET_TEST_DBUS_MONITOR))
        return;
    Shim shim;
    Service &s = *shim.service;
    const std::string tool = secretTool();
    s.bqs->answer({ pin(s.vault->recoveryText) });
    REQUIRE(shim.tool(tool, { "store", "--label=m", "k", "v" }, "MONITOR-MARKER").status == 0);

    int out[2];
    REQUIRE(pipe2(out, O_CLOEXEC) == 0);
    std::string monitor = BSECRET_TEST_DBUS_MONITOR, option = "--address", address = shim.bus.address;
    char *argv[] = { monitor.data(), option.data(), address.data(), nullptr };
    char *envp[] = { nullptr };
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, out[1], 1);
    posix_spawn_file_actions_adddup2(&actions, out[1], 2);
    pid_t pid = -1;
    REQUIRE(posix_spawn(&pid, monitor.c_str(), &actions, nullptr, argv, envp) == 0);
    posix_spawn_file_actions_destroy(&actions);
    ::close(out[1]);
    std::this_thread::sleep_for(500ms); // let it set up its matches

    s.bqs->answer({ consent(Consent::AllowOnce) });
    CHECK(shim.tool(tool, { "lookup", "k", "v" }).out == "MONITOR-MARKER");
    std::this_thread::sleep_for(200ms);
    kill(pid, SIGTERM);
    waitpid(pid, nullptr, 0);
    const std::string seen = drain(out[0]);
    CHECK(seen.find("AccessDenied") != std::string::npos); // BecomeMonitor refused
    CHECK(seen.find("MONITOR-MARKER") == std::string::npos);
    CHECK(seen.find("GetSecrets") == std::string::npos); // nothing of other connections at all
}

TEST_CASE("The shim's calls through sd-bus: sessions, properties, SetSecret, Lock/Unlock, isolation"
          * doctest::skip(kNoTools))
{
    Shim shim;
    Service &s = *shim.service;
    Client c(shim.bus.address);
    std::string sessionPath;
    {
        char *p = nullptr;
        REQUIRE(sd_bus_path_encode("/org/freedesktop/secrets/session", c.unique().c_str(), &p) >= 0);
        sessionPath = p;
        std::free(p);
    }

    // Sessions: plain only, its path names the caller.
    CHECK(c.call(kService, kIfService, "OpenSession", "sv", "dh-ietf1024-sha256-aes128-cbc-pkcs7", "ay", 0).error
          == "org.freedesktop.DBus.Error.NotSupported");
    BusAnswer opened = c.call(kService, kIfService, "OpenSession", "sv", "plain", "s", "");
    REQUIRE(opened.error.empty());
    REQUIRE(sd_bus_message_skip(opened.get(), "v") >= 0);
    CHECK(readPath(opened.get()) == sessionPath);
    CHECK(c.call(sessionPath.c_str(), "org.freedesktop.Secret.Session", "Close").error.empty());

    // One collection: the aliases, CreateCollection, the Collections property.
    BusAnswer alias = c.call(kService, kIfService, "ReadAlias", "s", "default");
    CHECK(readPath(alias.get()) == kCollection);
    alias = c.call(kService, kIfService, "ReadAlias", "s", "session");
    CHECK(readPath(alias.get()) == "/");
    BusAnswer created = c.call(kService, kIfService, "CreateCollection", "a{sv}s", 0, "default");
    CHECK(readPath(created.get()) == kCollection);
    CHECK(c.call(kService, kIfService, "SetAlias", "so", "x", kCollection).error
          == "org.freedesktop.DBus.Error.NotSupported");
    CHECK(c.call(kCollection, kIfCollection, "Delete").error == "org.freedesktop.DBus.Error.NotSupported");
    BusAnswer collections = c.call(kService, kIfProperties, "Get", "ss", kIfService, "Collections");
    REQUIRE(collections.error.empty());

    // CreateItem through an alias path; a secret naming another session is refused.
    auto createItem = [&](const std::string &session, const char *label, std::string_view value) {
        sd_bus_message *m = c.message(kName, "/org/freedesktop/secrets/aliases/default", kIfCollection, "CreateItem");
        REQUIRE(sd_bus_message_append(m, "a{sv}", 2, "org.freedesktop.Secret.Item.Label", "s", label,
                                      "org.freedesktop.Secret.Item.Attributes", "a{ss}", 1, "app", "test")
                >= 0);
        appendSecret(m, session, value, "text/plain");
        REQUIRE(sd_bus_message_append(m, "b", 0) >= 0);
        return c.send(m);
    };
    CHECK(createItem("/org/freedesktop/secrets/session/other", "x", "v").error
          == "org.freedesktop.Secret.Error.NoSession");
    CHECK(createItem(sessionPath, "big", std::string(kMaxValue + 1, 'x')).error
          == "org.freedesktop.DBus.Error.LimitsExceeded");
    s.bqs->answer({ pin(s.vault->recoveryText) });
    BusAnswer item = createItem(sessionPath, "first", "v1");
    REQUIRE(item.error.empty());
    const std::string path = readPath(item.get());
    CHECK(path.starts_with(std::string(kCollection) + "/"));
    CHECK(readPath(item.get()) == "/"); // no prompt object

    // Properties: GetAll, then Set Label and Attributes.
    BusAnswer all = c.call(path.c_str(), kIfProperties, "GetAll", "s", kIfItem);
    REQUIRE(all.error.empty());
    std::map<std::string, std::string> props;
    REQUIRE(sd_bus_message_enter_container(all.get(), SD_BUS_TYPE_ARRAY, "{sv}") >= 0);
    while (sd_bus_message_enter_container(all.get(), SD_BUS_TYPE_DICT_ENTRY, "sv") > 0) {
        const char *name = nullptr, *contents = nullptr;
        REQUIRE(sd_bus_message_read(all.get(), "s", &name) >= 0);
        REQUIRE(sd_bus_message_peek_type(all.get(), nullptr, &contents) >= 0);
        props[name] = contents;
        REQUIRE(sd_bus_message_skip(all.get(), "v") >= 0);
        REQUIRE(sd_bus_message_exit_container(all.get()) >= 0);
    }
    CHECK(props
          == std::map<std::string, std::string>{ { "Attributes", "a{ss}" },
                                                 { "Created", "t" },
                                                 { "Label", "s" },
                                                 { "Locked", "b" },
                                                 { "Modified", "t" } });
    CHECK(c.call(path.c_str(), kIfProperties, "Set", "ssv", kIfItem, "Label", "s", "renamed").error.empty());
    CHECK(c.call(path.c_str(), kIfProperties, "Set", "ssv", kIfItem, "Attributes", "a{ss}", 2, "app", "test", "k", "v")
                  .error.empty());
    CHECK(c.call(path.c_str(), kIfProperties, "Set", "ssv", kIfItem, "Created", "t", uint64_t{ 1 }).error
          == "org.freedesktop.DBus.Error.PropertyReadOnly");
    BusAnswer label = c.call(path.c_str(), kIfProperties, "Get", "ss", kIfItem, "Label");
    const char *text = nullptr;
    REQUIRE(sd_bus_message_read(label.get(), "v", "s", &text) >= 0);
    CHECK(std::string_view(text) == "renamed");
    const vault::Vault v = s.vault->reopen();
    REQUIRE(v.entries.size() == 1);
    CHECK(v.entries[0].attributes.size() == 2);

    // SetSecret, then GetSecret after consent: the new value and content type, same item.
    sd_bus_message *set = c.message(kName, path.c_str(), kIfItem, "SetSecret");
    appendSecret(set, sessionPath, "v2", "application/octet-stream");
    CHECK(c.send(set).error.empty());
    s.bqs->clear();
    s.bqs->answer({ consent(Consent::AllowOnce) });
    BusAnswer got = c.call(path.c_str(), kIfItem, "GetSecret", "o", sessionPath.c_str());
    REQUIRE(got.error.empty());
    CHECK(readSecret(got.get()) == std::pair<std::string, std::string>{ "v2", "application/octet-stream" });
    auto seen = s.bqs->seen(1);
    REQUIRE(seen.size() == 1);
    CHECK(seen[0].exe == selfExe());
    CHECK(seen[0].label == "renamed");

    // GetSecrets leaves out a refused item; GetSecret of a refused one is AccessDenied.
    s.bqs->answer({ consent(Consent::Deny) });
    BusAnswer secrets = c.call(kService, kIfService, "GetSecrets", "aoo", 1, path.c_str(), sessionPath.c_str());
    REQUIRE(secrets.error.empty());
    REQUIRE(sd_bus_message_enter_container(secrets.get(), SD_BUS_TYPE_ARRAY, "{o(oayays)}") >= 0);
    CHECK(sd_bus_message_at_end(secrets.get(), false) > 0);
    s.bqs->answer({ consent(Consent::Deny) });
    CHECK(c.call(path.c_str(), kIfItem, "GetSecret", "o", sessionPath.c_str()).error
          == "org.freedesktop.DBus.Error.AccessDenied");

    // Another program's item: no such object, and no prompt. (Stored by secret-tool.)
    REQUIRE(shim.tool(secretTool(), { "store", "--label=theirs", "app", "test" }, "theirs").status == 0);
    std::string theirs;
    for (const vault::Entry &e : s.vault->reopen().entries) {
        if (e.label == "theirs") {
            theirs = std::string(kCollection) + "/";
            for (uint8_t byte : e.id) {
                theirs.push_back("0123456789abcdef"[byte >> 4]);
                theirs.push_back("0123456789abcdef"[byte & 15]);
            }
        }
    }
    REQUIRE_FALSE(theirs.empty());
    s.bqs->clear();
    CHECK(c.call(theirs.c_str(), kIfItem, "GetSecret", "o", sessionPath.c_str()).error
          == "org.freedesktop.Secret.Error.NoSuchObject");
    CHECK(c.call(theirs.c_str(), kIfItem, "Delete").error == "org.freedesktop.Secret.Error.NoSuchObject");
    CHECK(c.call(theirs.c_str(), kIfProperties, "GetAll", "s", kIfItem).error
          == "org.freedesktop.Secret.Error.NoSuchObject");
    BusAnswer search = c.call(kService, kIfService, "SearchItems", "a{ss}", 1, "app", "test");
    std::vector<std::string> unlocked;
    REQUIRE(sd_bus_message_enter_container(search.get(), SD_BUS_TYPE_ARRAY, "o") >= 0);
    for (const char *p = nullptr; sd_bus_message_read(search.get(), "o", &p) > 0;)
        unlocked.emplace_back(p);
    CHECK(unlocked == std::vector<std::string>{ path });
    CHECK(s.bqs->seen().empty());

    // Lock: the collection reports it; Unlock prompts and echoes the objects; Delete.
    CHECK(c.call(kService, kIfService, "Lock", "ao", 1, kCollection).error.empty());
    BusAnswer locked = c.call(kCollection, kIfProperties, "Get", "ss", kIfCollection, "Locked");
    int isLocked = 0;
    REQUIRE(sd_bus_message_read(locked.get(), "v", "b", &isLocked) >= 0);
    CHECK(isLocked == 1);
    s.bqs->answer({ pin(s.vault->recoveryText) });
    BusAnswer unlock = c.call(kService, kIfService, "Unlock", "ao", 1, kCollection);
    REQUIRE(unlock.error.empty());
    std::vector<std::string> objects;
    REQUIRE(sd_bus_message_enter_container(unlock.get(), SD_BUS_TYPE_ARRAY, "o") >= 0);
    for (const char *p = nullptr; sd_bus_message_read(unlock.get(), "o", &p) > 0;)
        objects.emplace_back(p);
    CHECK(objects == std::vector<std::string>{ kCollection });
    BusAnswer deleted = c.call(path.c_str(), kIfItem, "Delete");
    REQUIRE(deleted.error.empty());
    CHECK(readPath(deleted.get()) == "/");
    CHECK(c.call(path.c_str(), kIfProperties, "GetAll", "s", kIfItem).error
          == "org.freedesktop.Secret.Error.NoSuchObject");
    CHECK(c.call(kService, kIfService, "ChangeLock", "o", kCollection).error
          == "org.freedesktop.DBus.Error.UnknownMethod");
}

namespace {

// Runs exe like B.QS launching it from a system entry: the child stops before its exec, so B.QS's launch
// record (the fake's table: pidfd inode -> exe) exists before the program can ask anything.
Run runLaunched(FakeBqs &bqs, const std::string &exe, std::vector<std::string> args, std::vector<std::string> env)
{
    int out[2];
    REQUIRE(pipe2(out, O_CLOEXEC) == 0);
    std::vector<char *> argv{ const_cast<char *>(exe.c_str()) }, envp;
    for (std::string &a : args)
        argv.push_back(a.data());
    argv.push_back(nullptr);
    for (std::string &e : env)
        envp.push_back(e.data());
    envp.push_back(nullptr);
    const pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        dup2(out[1], 1);
        raise(SIGSTOP);
        execve(exe.c_str(), argv.data(), envp.data());
        _exit(127);
    }
    ::close(out[1]);
    int status = 0;
    REQUIRE(waitpid(pid, &status, WUNTRACED) == pid);
    REQUIRE(WIFSTOPPED(status));
    const Fd pidfd(static_cast<int>(syscall(SYS_pidfd_open, pid, 0)));
    struct stat st{};
    REQUIRE(fstat(pidfd.get(), &st) == 0);
    bqs.launched(static_cast<uint64_t>(st.st_ino), exe);
    REQUIRE(kill(pid, SIGCONT) == 0);
    Run r;
    r.out = drain(out[0]);
    r.status = exitStatus(pid);
    return r;
}

// A copy of this machine's libm in dir: preloaded, a library from a place the user can write.
std::string libmCopy(const std::string &dir)
{
    std::ifstream maps("/proc/self/maps");
    std::string line, libc;
    while (std::getline(maps, line) && libc.empty()) {
        if (const size_t at = line.find('/'); at != std::string::npos && line.ends_with("/libc.so.6"))
            libc = line.substr(at);
    }
    REQUIRE_FALSE(libc.empty());
    const std::string copy = dir + "/libm.so.6";
    std::filesystem::copy_file(std::filesystem::path(libc).parent_path() / "libm.so.6", copy);
    return copy;
}

} // namespace

TEST_CASE("Single sign-on end to end: the broker's check on secret-tool, B.QS's launch record, the audit"
          * doctest::skip(kNoTools))
{
    // Where the real broker can find secret-tool clean: Yama >= 1, and not root (root may write every file).
    const bool cleanHere = geteuid() != 0 && identity::ptraceScope() >= 1;
    const std::string what =
            cleanHere ? "clean here: the silent path runs" : "not clean here (Yama 0 or root): the fallbacks run";
    MESSAGE(what);
    char path[] = "/tmp/bsecret-audit-XXXXXX";
    const Fd log(mkstemp(path));
    REQUIRE(log);
    unlink(path);
    const Fd saved(dup(2));
    REQUIRE(dup2(log.get(), 2) == 2);
    const std::string tool = secretTool();
    {
        Shim shim;
        Service &s = *shim.service;
        const std::vector<std::string> env{ shim.bus.env(), "HOME=" + s.root };
        s.bqs->answer({ pin(s.vault->recoveryText) });
        REQUIRE(shim.tool(tool, { "store", "--label=mail", "service", "sso" }, "pw-sso").status == 0);
        const Fd c = s.connect();
        s.bqs->answer({ consent(Consent::AllowOnce) }); // B.QS confirms "on"
        REQUIRE_FALSE(s.call(c, SsoRequest{ true }).status);

        // Launched by "B.QS": "always" offered only where the broker found it clean.
        s.bqs->clear();
        s.bqs->answer({ consent(cleanHere ? Consent::AllowAlways : Consent::AllowOnce) });
        CHECK(runLaunched(*s.bqs, tool, { "lookup", "service", "sso" }, env).out == "pw-sso");
        auto seen = s.bqs->seen(cleanHere ? 2 : 1);
        REQUIRE_FALSE(seen.empty());
        CHECK(seen.back().type == kConsentPrompt);
        CHECK(seen.back().always == cleanHere);
        CHECK(seen.front().type == (cleanHere ? kLaunchQuery : kConsentPrompt));

        // Again: silent where clean, else the prompt again.
        s.bqs->clear();
        if (!cleanHere)
            s.bqs->answer({ consent(Consent::AllowOnce) });
        CHECK(runLaunched(*s.bqs, tool, { "lookup", "service", "sso" }, env).out == "pw-sso");
        seen = s.bqs->seen(1);
        CHECK(seen.size() == 1);
        CHECK(seen.back().type == (cleanHere ? kLaunchQuery : kConsentPrompt));

        // Not launched by B.QS (a terminal's secret-tool): the prompt.
        s.bqs->clear();
        s.bqs->answer({ consent(Consent::AllowOnce) });
        CHECK(shim.tool(tool, { "lookup", "service", "sso" }).out == "pw-sso");
        CHECK(s.bqs->seen(1).back().type == kConsentPrompt);

        // Launched, but with a library from a writable place preloaded: the prompt.
        std::vector<std::string> preloaded = env;
        preloaded.push_back("LD_PRELOAD=" + libmCopy(s.root));
        s.bqs->clear();
        s.bqs->answer({ consent(Consent::AllowOnce) });
        CHECK(runLaunched(*s.bqs, tool, { "lookup", "service", "sso" }, preloaded).out == "pw-sso");
        seen = s.bqs->seen(1);
        CHECK(seen.back().type == kConsentPrompt);
        CHECK_FALSE(seen.back().always);
        CHECK(s.bqs->unanswered() == 0);
        CHECK(s.stop() == 0);
    }
    REQUIRE(dup2(saved.get(), 2) == 2);
    REQUIRE(lseek(log.get(), 0, SEEK_SET) == 0);
    std::string lines;
    char buf[4096];
    for (ssize_t n; (n = read(log.get(), buf, sizeof buf)) > 0;)
        lines.append(buf, static_cast<size_t>(n));
    INFO(lines);
    CHECK(lines.find("bsecret-core: audit: sso exe=" + selfExe() + " state=on result=ok") != std::string::npos);
    const std::string get = "bsecret-core: audit: get exe=" + tool + " id=";
    const auto has = [&](std::string_view tail) {
        for (size_t at = lines.find(get); at != std::string::npos; at = lines.find(get, at + 1)) {
            if (lines.substr(at, lines.find('\n', at) - at).ends_with(tail))
                return true;
        }
        return false;
    };
    if (cleanHere) {
        CHECK(has(" decision=always result=ok"));
        CHECK(has(" decision=sso result=ok"));
        CHECK(has(" decision=once sso=launch result=ok"));
        CHECK(has(" decision=once sso=mapping result=ok"));
    } else {
        CHECK_FALSE(has(" decision=sso result=ok"));
        CHECK(has(" decision=once result=ok")); // nothing marked: no sso= field
    }
}
