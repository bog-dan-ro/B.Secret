// SPDX-License-Identifier: GPL-3.0-or-later
// bsecretd: the native socket server (docs/protocols.md §1, §2). It reads each client's identity from
// the kernel when the client connects, decodes every request (the core decodes it again), and forwards
// it with the peer to the core over fd 3; the core's replies are routed back by connection number. On
// B.QS's session bus it also serves the Secret Service (SecretService.hpp). It holds no keys and links
// no crypto (a test checks its ELF NEEDED list). One sd-event loop, no threads.
#pragma once

#include "base/Bytes.hpp"
#include "base/Error.hpp"
#include "base/Fd.hpp"
#include "SecretService.hpp"

#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <systemd/sd-event.h>
#include <vector>

namespace bsecret::broker {

struct EventUnref
{
    void operator()(sd_event *e) const { sd_event_unref(e); }
};
struct SourceUnref
{
    void operator()(sd_event_source *s) const { sd_event_source_disable_unref(s); }
};
using Event = std::unique_ptr<sd_event, EventUnref>;
using Source = std::unique_ptr<sd_event_source, SourceUnref>;

class Agent;

class Broker
{
public:
    static constexpr size_t kMaxClients = 64;

    // core: the socketpair end from bsecret-core. runtimeDir: $XDG_RUNTIME_DIR; the socket is
    // <runtimeDir>/bsecret/socket, the directory 0700 and ours (anything else is refused). sshAgent: also
    // serve <runtimeDir>/bsecret/ssh-agent (Agent.hpp; B.QS's setting, BSECRET_SSH_AGENT=1).
    static Result<std::unique_ptr<Broker>> create(Fd core, const std::string &runtimeDir, bool sshAgent = false);
    Broker(const Broker &) = delete;
    Broker &operator=(const Broker &) = delete;
    ~Broker();

    // Until SIGTERM/SIGINT or the core closes its end. Returns the exit status.
    int run();

private:
    struct Client
    {
        Broker *broker = nullptr;
        uint32_t id = 0;
        Fd fd;
        Source source;
        std::optional<Error> refused; // no owner id (e.g. a deleted executable): every request gets this
        Bytes owner;
        std::string exe;
        uint32_t pid = 0;
        uint32_t uid = 0;
        uint64_t cgroupId = 0;
        Fd pidfd; // for the single sign-on check at each Get
        uint64_t inode = 0;
        // Who started the client, and who started that one (empty: none, or not identifiable): what an
        // Ask prompt shows as the requester.
        std::string parentExe, parentName, grandparentExe, grandparentName;
    };

    Broker() = default;
    static int onListen(sd_event_source *, int fd, uint32_t revents, void *self);
    static int onClient(sd_event_source *, int fd, uint32_t revents, void *client);
    static int onCore(sd_event_source *, int fd, uint32_t revents, void *self);

    void accept();
    void read(Client &c);
    void reply(Client &c, ByteView message);
    void close(uint32_t id);
    void toCore(ByteView message);
    void flushCore();
    void fromCore();

    Event m_event;
    Fd m_core;
    Source m_coreSource;
    Fd m_listen;
    Source m_listenSource;
    std::string m_path;
    std::map<uint32_t, std::unique_ptr<Client>> m_clients;
    uint32_t m_next = 1;
    std::deque<Bytes> m_pending; // Forwards the core's socket could not take yet
    std::vector<uint8_t> m_rx;
    std::vector<uint8_t> m_tx;
    std::unique_ptr<SecretService> m_secrets; // after m_event: its bus is attached to the loop
    std::unique_ptr<Agent> m_agent; // after m_event, likewise
};

} // namespace bsecret::broker
