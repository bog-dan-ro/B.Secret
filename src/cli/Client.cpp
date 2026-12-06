// SPDX-License-Identifier: GPL-3.0-or-later
#include "Client.hpp"

#include <cerrno>
#include <cstdlib>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>

namespace bsecret::cli {

Result<std::unique_ptr<Client>> Client::connect()
{
    const char *runtime = std::getenv("XDG_RUNTIME_DIR");
    if (!runtime || runtime[0] != '/')
        return fail(Errc::NotFound);
    const std::string path = std::string(runtime) + "/bsecret/socket";
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (path.size() >= sizeof addr.sun_path)
        return fail(Errc::TooLarge);
    path.copy(addr.sun_path, sizeof addr.sun_path - 1);
    Fd fd(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0));
    if (!fd || ::connect(fd.get(), reinterpret_cast<const sockaddr *>(&addr), sizeof addr) != 0)
        return fail(Errc::System, errno);
    auto tx = secureArena().allocate(proto::kMaxMessage);
    auto rx = secureArena().allocate(proto::kMaxMessage);
    if (!tx || !rx)
        return fail(Errc::ArenaFull);
    return std::unique_ptr<Client>(new Client(std::move(fd), std::move(*tx), std::move(*rx)));
}

Result<proto::DecodedReply> Client::call(const proto::Request &request)
{
    const uint32_t id = m_next++;
    auto message = proto::encodeRequest(m_tx.span(), id, request);
    if (!message)
        return std::unexpected(message.error());
    const bool sent =
            send(m_fd.get(), message->data(), message->size(), MSG_NOSIGNAL) == static_cast<ssize_t>(message->size());
    const int error = errno;
    wipe(m_tx.span());
    if (!sent)
        return fail(Errc::System, error);
    wipe(m_rx.span());
    const ssize_t n = recv(m_fd.get(), m_rx.data(), m_rx.size(), 0);
    if (n < 0)
        return fail(Errc::System, errno);
    if (n == 0)
        return fail(Errc::System, ECONNRESET); // the broker dropped us, or the service ended
    auto reply = proto::decodeReply(ByteView(m_rx.data(), static_cast<size_t>(n)));
    if (!reply)
        return std::unexpected(reply.error());
    if (reply->header.id != id || reply->header.type != static_cast<uint16_t>(proto::opOf(request)))
        return fail(Errc::Malformed);
    return reply;
}

} // namespace bsecret::cli
