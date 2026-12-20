// SPDX-License-Identifier: GPL-3.0-or-later
#include "Agent.hpp"

#include "base/Audit.hpp"
#include "identity/Identity.hpp"
#include "proto/CoreChannel.hpp"
#include "proto/SshAgent.hpp"

#include <cerrno>
#include <fcntl.h>
#include <pwd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace bsecret::broker {

namespace ssh = proto::ssh;

struct Agent::Connection
{
    Agent *agent = nullptr;
    uint32_t conn = 0;
    Fd fd;
    Source source;
    std::optional<Error> refused; // no owner id: every request gets FAILURE
    Bytes owner;
    std::string exe;
    uint32_t pid = 0;
    uint32_t uid = 0;
    uint64_t cgroupId = 0;
    uint64_t inode = 0;
    std::string parentExe, parentName, grandparentExe, grandparentName;
    std::string destination; // known_hosts' name for the host ssh's command line names; "" if none
    Bytes rx; // received, not yet handled
    Bytes hostKey, sessionId, bindSignature; // the session-bind; hostKey empty: none yet
    bool closed = false; // forwarding (or a second bind): served nothing more
    uint8_t waiting = 0; // the agent request a Forward is out for; 0: none
};

namespace {

constexpr size_t kMaxKnownHostsFile = 4 * 1024 * 1024;

std::string readSmallFile(const std::string &path)
{
    const Fd fd(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOCTTY));
    struct stat st;
    if (!fd || fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > static_cast<off_t>(kMaxKnownHostsFile))
        return {};
    std::string text(static_cast<size_t>(st.st_size), '\0');
    size_t length = 0;
    while (length < text.size()) {
        const ssize_t n = ::read(fd.get(), text.data() + length, text.size() - length);
        if (n <= 0)
            break;
        length += static_cast<size_t>(n);
    }
    text.resize(length);
    return text;
}

// OpenSSH's default known_hosts files: the user's (home from the password database, as ssh takes it) and
// the system's. The host-name fields of the lines with hostKey.
std::vector<std::string> knownHostsFor(ByteView hostKey)
{
    std::vector<std::string> files = { "/etc/ssh/ssh_known_hosts", "/etc/ssh/ssh_known_hosts2" };
    passwd pw, *found = nullptr;
    std::vector<char> buffer(16 * 1024);
    if (getpwuid_r(geteuid(), &pw, buffer.data(), buffer.size(), &found) == 0 && found && pw.pw_dir[0] == '/') {
        files.insert(files.begin(), std::string(pw.pw_dir) + "/.ssh/known_hosts2");
        files.insert(files.begin(), std::string(pw.pw_dir) + "/.ssh/known_hosts");
    }
    std::vector<std::string> out;
    for (const std::string &file : files) {
        for (std::string &field : ssh::knownHostsFor(readSmallFile(file), hostKey, proto::kMaxKnownHosts - out.size(),
                                                     proto::kMaxKnownHostsField))
            out.push_back(std::move(field));
    }
    return out;
}

// For ssh only (the executable, as the kernel names it): known_hosts' name for its destination.
std::string destinationOf(const identity::PeerIdentity &peer)
{
    if (!peer.exe.ends_with("/ssh"))
        return {};
    const auto argv = identity::commandLine(peer);
    if (!argv)
        return {};
    const auto d = ssh::sshDestination(*argv);
    return d ? ssh::knownHostsName(*d) : std::string{};
}

} // namespace

Result<std::unique_ptr<Agent>> Agent::start(sd_event *event, const std::string &dir, ToCore toCore)
{
    std::unique_ptr<Agent> a(new Agent(std::move(toCore)));
    a->m_event = event;
    a->m_request.resize(proto::kMaxMessage);
    a->m_forward.resize(proto::kMaxCoreMessage);
    a->m_path = dir + "/ssh-agent";
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (a->m_path.size() >= sizeof addr.sun_path)
        return fail(Errc::TooLarge);
    a->m_path.copy(addr.sun_path, sizeof addr.sun_path - 1);
    if (unlink(a->m_path.c_str()) != 0 && errno != ENOENT)
        return fail(Errc::System, errno);
    a->m_listen = Fd(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    if (!a->m_listen || bind(a->m_listen.get(), reinterpret_cast<const sockaddr *>(&addr), sizeof addr) != 0
        || chmod(a->m_path.c_str(), 0600) != 0 || listen(a->m_listen.get(), 16) != 0)
        return fail(Errc::System, errno);
    sd_event_source *source = nullptr;
    if (sd_event_add_io(event, &source, a->m_listen.get(), EPOLLIN, onListen, a.get()) < 0)
        return fail(Errc::System, ENOMEM);
    a->m_listenSource.reset(source);
    return a;
}

Agent::Agent(ToCore toCore) : m_toCore(std::move(toCore)) { }

Agent::~Agent()
{
    m_connections.clear();
    if (!m_path.empty())
        unlink(m_path.c_str());
}

int Agent::onListen(sd_event_source *, int, uint32_t, void *self)
{
    static_cast<Agent *>(self)->accept();
    return 0;
}

int Agent::onConnection(sd_event_source *, int, uint32_t revents, void *connection)
{
    Connection &c = *static_cast<Connection *>(connection);
    if (revents & EPOLLIN)
        c.agent->read(c);
    else if (revents & (EPOLLHUP | EPOLLERR))
        c.agent->close(c.conn);
    return 0;
}

void Agent::accept()
{
    for (;;) {
        Fd fd(accept4(m_listen.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK));
        if (!fd)
            return;
        if (m_connections.size() >= kMaxConnections)
            continue;
        auto peer = identity::peerIdentity(fd.get());
        if (!peer) {
            audit::event("refused", { { "reason", "unidentifiable" }, { "socket", "ssh-agent" } });
            continue;
        }
        if (peer->uid != geteuid()) {
            audit::event("refused", { { "reason", "uid" }, { "socket", "ssh-agent" }, { "exe", peer->exe } });
            continue;
        }
        auto c = std::make_unique<Connection>();
        c->agent = this;
        do
            m_next = (m_next + 1) & (kConnBit - 1);
        while (m_connections.contains(m_next | kConnBit));
        c->conn = m_next | kConnBit;
        c->exe = peer->exe;
        c->pid = static_cast<uint32_t>(peer->pid);
        c->uid = peer->uid;
        c->cgroupId = peer->cgroupId;
        c->inode = peer->inode;
        if (auto owner = identity::ownerId(*peer)) {
            c->owner = std::move(*owner);
        } else {
            c->refused = owner.error();
            audit::event("refused", { { "reason", "owner" }, { "socket", "ssh-agent" }, { "exe", peer->exe } });
        }
        if (auto parent = identity::parentOf(peer->pidfd.get())) {
            c->parentExe = parent->exe;
            c->parentName = parent->name;
            if (auto grandparent = identity::parentOf(parent->pidfd.get())) {
                c->grandparentExe = grandparent->exe;
                c->grandparentName = grandparent->name;
            }
        }
        c->destination = destinationOf(*peer);
        sd_event_source *source = nullptr;
        if (sd_event_add_io(m_event, &source, fd.get(), EPOLLIN, onConnection, c.get()) < 0)
            continue;
        c->source.reset(source);
        c->fd = std::move(fd);
        m_connections.emplace(c->conn, std::move(c));
    }
}

void Agent::read(Connection &c)
{
    uint8_t buffer[4096];
    const ssize_t n = recv(c.fd.get(), buffer, sizeof buffer, MSG_DONTWAIT);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
        return;
    if (n <= 0)
        return close(c.conn);
    c.rx.insert(c.rx.end(), buffer, buffer + n);
    drain(c);
}

// Handles every whole message received, one at a time: stops while a Forward is out.
void Agent::drain(Connection &c)
{
    const uint32_t conn = c.conn;
    while (c.waiting == 0 && c.rx.size() >= 4) {
        const size_t length = static_cast<size_t>(c.rx[0]) << 24 | static_cast<size_t>(c.rx[1]) << 16
                | static_cast<size_t>(c.rx[2]) << 8 | c.rx[3];
        if (length == 0 || length > kMaxMessage)
            return close(conn);
        if (c.rx.size() < 4 + length)
            return;
        const Bytes message(c.rx.begin() + 4, c.rx.begin() + 4 + static_cast<ptrdiff_t>(length));
        c.rx.erase(c.rx.begin(), c.rx.begin() + 4 + static_cast<ptrdiff_t>(length));
        handle(c, message);
        if (!m_connections.contains(conn))
            return; // closed while handling
    }
}

void Agent::handle(Connection &c, ByteView message)
{
    const auto request = ssh::decodeAgentRequest(message);
    if (!request || c.refused || c.closed)
        return write(c, ssh::encodeStatus(ssh::kFailure));
    if (const auto *bind = std::get_if<ssh::SessionBind>(&*request)) {
        if (bind->forwarding || !c.hostKey.empty() || bind->hostKey.empty() || bind->hostKey.size() > proto::kMaxSshBlob
            || bind->sessionId.size() > proto::kMaxSshSessionId || bind->signature.size() > proto::kMaxSshBlob) {
            c.closed = true; // A5: no forwarding in v1; one binding per connection
            audit::event("refused",
                         { { "reason", bind->forwarding ? "agent-forwarding" : "session-bind" }, { "exe", c.exe } });
            return write(c, ssh::encodeStatus(ssh::kFailure));
        }
        c.hostKey.assign(bind->hostKey.begin(), bind->hostKey.end());
        c.sessionId.assign(bind->sessionId.begin(), bind->sessionId.end());
        c.bindSignature.assign(bind->signature.begin(), bind->signature.end());
        return write(c, ssh::encodeStatus(ssh::kSuccess)); // verified by the core, before it signs
    }
    if (std::holds_alternative<ssh::RequestIdentities>(*request))
        return forward(c, ssh::kRequestIdentities, proto::SshIdentitiesRequest{});
    if (const auto *sign = std::get_if<ssh::SignRequest>(&*request)) {
        if (sign->key.size() > proto::kMaxSshBlob || sign->data.size() > proto::kMaxSshData)
            return write(c, ssh::encodeStatus(ssh::kFailure));
        const std::vector<std::string> known =
                c.hostKey.empty() ? std::vector<std::string>{} : knownHostsFor(c.hostKey);
        proto::SshSignRequest r;
        r.key = sign->key;
        r.data = sign->data;
        r.flags = sign->flags;
        r.hostKey = c.hostKey;
        r.sessionId = c.sessionId;
        r.bindSignature = c.bindSignature;
        r.destination = c.destination;
        for (const std::string &field : known)
            r.knownHosts.push_back(field);
        return forward(c, ssh::kSignRequest, r);
    }
    write(c, ssh::encodeStatus(ssh::kFailure)); // add, remove, lock, other extensions: not served
}

void Agent::forward(Connection &c, uint8_t type, const proto::Request &request)
{
    auto message = proto::encodeRequest(m_request, 1, request);
    const proto::Peer peer{
        c.owner,
        c.exe,
        c.pid,
        c.uid,
        c.cgroupId,
        { c.parentExe, c.parentName },
        { c.grandparentExe, c.grandparentName },
        c.inode // no single sign-on for signatures (SSO5): sso stays NotChecked
    };
    auto forward = message ? proto::encodeForward(m_forward, { c.conn, peer, *message })
                           : Result<ByteView>(std::unexpected(message.error()));
    if (!forward)
        return write(c, ssh::encodeStatus(ssh::kFailure));
    c.waiting = type;
    sd_event_source_set_enabled(c.source.get(), SD_EVENT_OFF); // one request at a time
    m_toCore(*forward);
}

void Agent::back(uint32_t conn, ByteView reply)
{
    const auto it = m_connections.find(conn);
    if (it == m_connections.end())
        return; // the client left meanwhile
    Connection &c = *it->second;
    const uint8_t type = c.waiting;
    c.waiting = 0;
    const auto r = proto::decodeReply(reply);
    Bytes out = ssh::encodeStatus(ssh::kFailure);
    if (r && !r->status) {
        if (const auto *keys = std::get_if<proto::SshIdentitiesReply>(&r->body);
            keys && type == ssh::kRequestIdentities) {
            std::vector<ssh::Identity> identities;
            for (const proto::SshKey &k : keys->keys)
                identities.push_back({ k.blob, k.comment });
            out = ssh::encodeIdentities(identities);
        } else if (const auto *sig = std::get_if<proto::SshSignReply>(&r->body); sig && type == ssh::kSignRequest) {
            out = ssh::encodeSignResponse(sig->signature);
        }
    }
    write(c, out);
    if (!m_connections.contains(conn))
        return;
    sd_event_source_set_enabled(c.source.get(), SD_EVENT_ON);
    drain(c);
}

void Agent::write(Connection &c, const Bytes &reply)
{
    if (send(c.fd.get(), reply.data(), reply.size(), MSG_NOSIGNAL | MSG_DONTWAIT) != static_cast<ssize_t>(reply.size()))
        close(c.conn); // replies are small: a client that does not read them loses the connection
}

void Agent::close(uint32_t conn)
{
    m_connections.erase(conn);
}

} // namespace bsecret::broker
