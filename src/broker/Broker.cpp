// SPDX-License-Identifier: GPL-3.0-or-later
#include "Broker.hpp"

#include "Agent.hpp"
#include "base/Audit.hpp"
#include "base/SecureArena.hpp"
#include "identity/Clean.hpp"
#include "identity/Identity.hpp"
#include "proto/CoreChannel.hpp"
#include "proto/Native.hpp"

#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <cstdio>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace bsecret::broker {

namespace {

// One packet into buf; 0 = closed or unusable (an error, or a packet over the limit, MSG_TRUNC);
// -1 = nothing to read now.
ssize_t receive(int fd, std::vector<uint8_t> &buf, size_t limit)
{
    iovec iov{ buf.data(), limit };
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    const ssize_t n = recvmsg(fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    if (n < 0)
        return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? -1 : 0;
    if (msg.msg_flags & MSG_TRUNC) {
        audit::event("refused", { { "reason", "oversized" } });
        return 0;
    }
    return n;
}

Result<Fd> listenOn(const std::string &runtimeDir, std::string &path)
{
    const std::string dir = runtimeDir + "/bsecret";
    if (mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST)
        return fail(Errc::System, errno);
    struct stat st;
    if (lstat(dir.c_str(), &st) != 0)
        return fail(Errc::System, errno);
    if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 07777) != 0700)
        return fail(Errc::Policy); // someone else's or an open directory: do not serve from it
    path = dir + "/socket";
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (path.size() >= sizeof addr.sun_path)
        return fail(Errc::TooLarge);
    path.copy(addr.sun_path, sizeof addr.sun_path - 1);
    if (unlink(path.c_str()) != 0 && errno != ENOENT) // a stale socket of an earlier broker
        return fail(Errc::System, errno);
    Fd fd(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    if (!fd || bind(fd.get(), reinterpret_cast<const sockaddr *>(&addr), sizeof addr) != 0
        || chmod(path.c_str(), 0600) != 0 || listen(fd.get(), 16) != 0)
        return fail(Errc::System, errno);
    return fd;
}

} // namespace

Result<std::unique_ptr<Broker>> Broker::create(Fd core, const std::string &runtimeDir, bool sshAgent)
{
    std::unique_ptr<Broker> b(new Broker);
    b->m_rx.resize(proto::kMaxCoreMessage);
    b->m_tx.resize(proto::kMaxCoreMessage);
    auto listen = listenOn(runtimeDir, b->m_path);
    if (!listen)
        return std::unexpected(listen.error());
    b->m_listen = std::move(*listen);
    b->m_core = std::move(core);
    if (fcntl(b->m_core.get(), F_SETFL, O_NONBLOCK) != 0)
        return fail(Errc::System, errno);

    sd_event *e = nullptr;
    sd_event_source *listenSource = nullptr, *coreSource = nullptr;
    if (sd_event_new(&e) < 0)
        return fail(Errc::System, ENOMEM);
    b->m_event.reset(e);
    if (sd_event_add_io(e, &listenSource, b->m_listen.get(), EPOLLIN, onListen, b.get()) < 0
        || sd_event_add_io(e, &coreSource, b->m_core.get(), EPOLLIN, onCore, b.get()) < 0
        || sd_event_add_signal(e, nullptr, SIGTERM | SD_EVENT_SIGNAL_PROCMASK, nullptr, nullptr) < 0
        || sd_event_add_signal(e, nullptr, SIGINT | SD_EVENT_SIGNAL_PROCMASK, nullptr, nullptr) < 0)
        return fail(Errc::System, ENOMEM);
    b->m_listenSource.reset(listenSource);
    b->m_coreSource.reset(coreSource);
    Broker *self = b.get();
    b->m_secrets = SecretService::start(e, [self](ByteView forward) { self->toCore(forward); });
    if (sshAgent) {
        auto agent = Agent::start(e, runtimeDir + "/bsecret", [self](ByteView forward) { self->toCore(forward); });
        if (!agent)
            return std::unexpected(agent.error());
        b->m_agent = std::move(*agent);
    }
    return b;
}

Broker::~Broker()
{
    m_agent.reset();
    m_clients.clear();
    if (!m_path.empty())
        unlink(m_path.c_str());
}

int Broker::run()
{
    return sd_event_loop(m_event.get()) < 0 ? 1 : 0;
}

int Broker::onListen(sd_event_source *, int, uint32_t, void *self)
{
    static_cast<Broker *>(self)->accept();
    return 0;
}

int Broker::onClient(sd_event_source *, int, uint32_t revents, void *client)
{
    Client &c = *static_cast<Client *>(client);
    if (revents & EPOLLIN)
        c.broker->read(c);
    else if (revents & (EPOLLHUP | EPOLLERR))
        c.broker->close(c.id);
    return 0;
}

int Broker::onCore(sd_event_source *, int, uint32_t revents, void *self)
{
    auto *b = static_cast<Broker *>(self);
    if (revents & EPOLLOUT)
        b->flushCore();
    if (revents & EPOLLIN)
        b->fromCore();
    else if (revents & (EPOLLHUP | EPOLLERR))
        sd_event_exit(b->m_event.get(), 0); // the core is gone: so is the service
    return 0;
}

void Broker::accept()
{
    for (;;) {
        Fd fd(accept4(m_listen.get(), nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK));
        if (!fd)
            return; // EAGAIN, or a client that gave up
        if (m_clients.size() >= kMaxClients)
            continue;
        auto peer = identity::peerIdentity(fd.get());
        if (!peer) {
            const std::string detail = std::to_string(peer.error().detail);
            audit::event("refused",
                         { { "reason", "unidentifiable" },
                           { "error", audit::errorName(peer.error().code) },
                           { "detail", detail } });
            continue;
        }
        if (peer->uid != geteuid()) { // another user (root): not served
            const std::string uid = std::to_string(peer->uid);
            audit::event("refused", { { "reason", "uid" }, { "uid", uid }, { "exe", peer->exe } });
            continue;
        }
        auto c = std::make_unique<Client>();
        c->broker = this;
        c->id = m_next++;
        if (m_next >= Agent::kConnBit) // the agent's and the D-Bus calls' numbers
            m_next = 1;
        c->exe = peer->exe;
        c->pid = static_cast<uint32_t>(peer->pid);
        c->uid = peer->uid;
        c->cgroupId = peer->cgroupId;
        c->inode = peer->inode;
        if (auto owner = identity::ownerId(*peer)) {
            c->owner = std::move(*owner);
        } else {
            c->refused = owner.error();
            audit::event("refused", { { "reason", "owner" }, { "exe", peer->exe } });
        }
        if (auto parent = identity::parentOf(peer->pidfd.get())) {
            c->parentExe = parent->exe;
            c->parentName = parent->name;
            if (auto grandparent = identity::parentOf(parent->pidfd.get())) {
                c->grandparentExe = grandparent->exe;
                c->grandparentName = grandparent->name;
            }
        }
        c->pidfd = std::move(peer->pidfd);
        sd_event_source *source = nullptr;
        if (sd_event_add_io(m_event.get(), &source, fd.get(), EPOLLIN, onClient, c.get()) < 0)
            continue;
        c->source.reset(source);
        c->fd = std::move(fd);
        m_clients.emplace(c->id, std::move(c));
    }
}

void Broker::read(Client &c)
{
    const ssize_t n = receive(c.fd.get(), m_rx, proto::kMaxMessage);
    if (n < 0)
        return;
    if (n == 0)
        return close(c.id);
    const ByteView message(m_rx.data(), static_cast<size_t>(n));
    auto request = proto::decodeRequest(message);
    std::optional<Error> answer = request ? c.refused : std::optional<Error>(request.error());
    if (request && !answer
        && (std::holds_alternative<proto::SshIdentitiesRequest>(request->request)
            || std::holds_alternative<proto::SshSignRequest>(request->request)))
        answer = Error{ Errc::Policy }; // the agent socket's operations: their fields are the broker's word
    if (answer) {
        Reader in(message);
        const auto header = proto::wire::readHeader(in);
        if (!header) {
            wipe({ m_rx.data(), static_cast<size_t>(n) });
            return close(c.id);
        }
        auto error = proto::encodeError(m_tx, static_cast<proto::Op>(header->type), header->id, *answer);
        if (error)
            reply(c, *error);
    } else {
        proto::Peer peer{ c.owner,
                          c.exe,
                          c.pid,
                          c.uid,
                          c.cgroupId,
                          { c.parentExe, c.parentName },
                          { c.grandparentExe, c.grandparentName },
                          c.inode };
        // Single sign-on (docs/sso.md): checked at every release, now, not at connect; and at every manager
        // operation, whose gate is the same check (docs/manager.md).
        const auto op = proto::opOf(request->request);
        if (op == proto::Op::Get || (op >= proto::Op::ManagerList && op <= proto::Op::ManagerChange))
            peer.sso = identity::cleanCheck(c.pidfd.get(), static_cast<pid_t>(c.pid));
        if (auto forward = proto::encodeForward(m_tx, { c.id, peer, message })) {
            toCore(*forward);
            sd_event_source_set_enabled(c.source.get(), SD_EVENT_OFF); // one request at a time
        }
    }
    wipe({ m_rx.data(), static_cast<size_t>(n) });
    wipe(m_tx);
}

void Broker::reply(Client &c, ByteView message)
{
    if (send(c.fd.get(), message.data(), message.size(), MSG_NOSIGNAL | MSG_DONTWAIT)
        != static_cast<ssize_t>(message.size()))
        close(c.id); // a client that does not read its reply loses the connection
}

void Broker::close(uint32_t id)
{
    m_clients.erase(id);
}

void Broker::toCore(ByteView message)
{
    if (m_pending.empty()) {
        const ssize_t n = send(m_core.get(), message.data(), message.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n == static_cast<ssize_t>(message.size()))
            return;
        if (n >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
            sd_event_exit(m_event.get(), 1);
            return;
        }
    }
    m_pending.emplace_back(message.begin(), message.end());
    sd_event_source_set_io_events(m_coreSource.get(), EPOLLIN | EPOLLOUT);
}

void Broker::flushCore()
{
    while (!m_pending.empty()) {
        Bytes &front = m_pending.front();
        const ssize_t n = send(m_core.get(), front.data(), front.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return;
        if (n != static_cast<ssize_t>(front.size())) {
            sd_event_exit(m_event.get(), 1);
            return;
        }
        wipe(front);
        m_pending.pop_front();
    }
    sd_event_source_set_io_events(m_coreSource.get(), EPOLLIN);
}

void Broker::fromCore()
{
    for (;;) {
        const ssize_t n = receive(m_core.get(), m_rx, proto::kHeaderSize + proto::kMaxMessage);
        if (n < 0)
            return;
        if (n == 0) {
            sd_event_exit(m_event.get(), 0);
            return;
        }
        auto back = proto::decodeBack(ByteView(m_rx.data(), static_cast<size_t>(n)));
        if (!back) {
            std::fprintf(stderr, "bsecretd: malformed message from the core\n");
            sd_event_exit(m_event.get(), 1);
            return;
        }
        if (back->conn & SecretService::kConnBit) {
            if (m_secrets)
                m_secrets->back(back->conn, back->message);
        } else if (back->conn & Agent::kConnBit) {
            if (m_agent)
                m_agent->back(back->conn, back->message);
        } else if (const auto it = m_clients.find(back->conn); it != m_clients.end()) {
            Client &c = *it->second;
            reply(c, back->message);
            if (m_clients.contains(back->conn))
                sd_event_source_set_enabled(c.source.get(), SD_EVENT_ON);
        }
        wipe({ m_rx.data(), static_cast<size_t>(n) });
    }
}

} // namespace bsecret::broker
