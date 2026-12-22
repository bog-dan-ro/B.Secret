// SPDX-License-Identifier: GPL-3.0-or-later
#include "Connection.hpp"

#include "base/SecureArena.hpp" // wipe()

#include <QSocketNotifier>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace bsecret::manager {

Connection::Connection(QObject *parent) : QObject(parent), m_rx(proto::kMaxMessage) { }

Connection::~Connection()
{
    if (m_fd >= 0)
        ::close(m_fd);
    wipe(m_rx);
}

bool Connection::open()
{
    const char *runtime = std::getenv("XDG_RUNTIME_DIR");
    if (!runtime || !*runtime)
        return false;
    const std::string path = std::string(runtime) + "/bsecret/socket";
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (path.size() >= sizeof(address.sun_path))
        return false;
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    const int fd = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    if (::connect(fd, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) != 0) {
        ::close(fd);
        return false;
    }
    m_fd = fd;
    m_notifier = new QSocketNotifier(fd, QSocketNotifier::Read, this);
    connect(m_notifier, &QSocketNotifier::activated, this, &Connection::receive);
    return true;
}

void Connection::call(const proto::Request &request, Done done)
{
    Pending p;
    p.message.resize(proto::kMaxMessage);
    p.op = static_cast<uint16_t>(proto::opOf(request));
    p.id = m_next++;
    p.done = std::move(done);
    auto encoded = proto::encodeRequest(p.message, p.id, request);
    if (!encoded || m_fd < 0) {
        const Error error = encoded ? Error{ Errc::Transport } : encoded.error();
        wipe(p.message);
        p.done(std::unexpected(error));
        return;
    }
    p.message.resize(encoded->size());
    m_queue.push_back(std::move(p));
    if (!m_onWire)
        send();
}

void Connection::send()
{
    Pending &p = m_queue.front();
    m_onWire = true;
    const ssize_t n = ::send(m_fd, p.message.data(), p.message.size(), MSG_NOSIGNAL);
    wipe(p.message); // it can carry a value to store
    if (n != static_cast<ssize_t>(p.message.size()))
        fail({ Errc::Transport, errno });
}

void Connection::receive()
{
    const ssize_t n = ::recv(m_fd, m_rx.data(), m_rx.size(), MSG_TRUNC);
    if (n <= 0 || static_cast<size_t>(n) > m_rx.size())
        return fail({ Errc::Transport, n < 0 ? errno : 0 });
    if (m_queue.empty())
        return fail({ Errc::Malformed });
    Pending p = std::move(m_queue.front());
    m_queue.pop_front();
    m_onWire = false; // the callback may send the next request itself
    auto reply = proto::decodeReply(ByteView(m_rx.data(), static_cast<size_t>(n)));
    if (reply && (reply->header.type != p.op || reply->header.id != p.id))
        reply = std::unexpected(Error{ Errc::Malformed });
    p.done(reply);
    wipe(m_rx);
    if (!m_onWire && !m_queue.empty() && m_fd >= 0)
        send();
}

// The connection is unusable: every waiting request gets the error, and the window is told.
void Connection::fail(Error error)
{
    if (m_notifier) {
        m_notifier->setEnabled(false);
        m_notifier->deleteLater();
        m_notifier = nullptr;
    }
    if (m_fd >= 0)
        ::close(m_fd);
    m_fd = -1;
    m_onWire = false;
    std::deque<Pending> waiting;
    waiting.swap(m_queue);
    for (Pending &p : waiting)
        p.done(std::unexpected(error));
    Q_EMIT closed();
}

} // namespace bsecret::manager
