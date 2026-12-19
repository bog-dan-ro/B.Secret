// SPDX-License-Identifier: GPL-3.0-or-later
// B.Secret as the session's SSH agent, the broker's half (handoff 05, B; docs/ssh-agent.md): the socket
// <runtimeDir>/bsecret/ssh-agent (SOCK_STREAM, the OpenSSH agent protocol). Each connection's client is
// identified from the kernel when it connects, like a native client; for ssh also the host its command line
// names. The session-bind ssh sends is kept per connection; REQUEST_IDENTITIES and SIGN_REQUEST become the
// native SshIdentities and SshSign, forwarded to the core with that binding and the known_hosts lines that
// carry its host key; everything else is answered FAILURE here. Agent forwarding is refused: a forwarding
// session-bind (or a second one) gets FAILURE and the connection is served nothing more. No crypto here.
#pragma once

#include "Broker.hpp"
#include "base/Bytes.hpp"

#include <functional>
#include <map>
#include <memory>
#include <string>

namespace bsecret::broker {

class Agent
{
public:
    static constexpr uint32_t kConnBit = 0x40000000; // the core-channel connection numbers of agent requests
    static constexpr size_t kMaxConnections = 64;
    static constexpr size_t kMaxMessage = 64 * 1024; // a longer agent message closes the connection
    using ToCore = std::function<void(ByteView forward)>;

    // dir: the broker's directory (<runtimeDir>/bsecret, already checked: 0700 and ours).
    static Result<std::unique_ptr<Agent>> start(sd_event *event, const std::string &dir, ToCore toCore);
    Agent(const Agent &) = delete;
    Agent &operator=(const Agent &) = delete;
    ~Agent();

    // The core's reply to one of the agent's Forwards (conn has kConnBit).
    void back(uint32_t conn, ByteView reply);

    struct Connection;

private:
    explicit Agent(ToCore toCore); // out of line: Connection is complete only in Agent.cpp
    static int onListen(sd_event_source *, int fd, uint32_t revents, void *self);
    static int onConnection(sd_event_source *, int fd, uint32_t revents, void *connection);

    void accept();
    void read(Connection &c);
    void drain(Connection &c);
    void handle(Connection &c, ByteView message);
    void forward(Connection &c, uint8_t type, const proto::Request &request);
    void write(Connection &c, const Bytes &reply);
    void close(uint32_t conn);

    ToCore m_toCore;
    sd_event *m_event = nullptr;
    Fd m_listen;
    Source m_listenSource;
    std::string m_path;
    std::map<uint32_t, std::unique_ptr<Connection>> m_connections;
    uint32_t m_next = 0;
    std::vector<uint8_t> m_request;
    std::vector<uint8_t> m_forward;
};

} // namespace bsecret::broker
