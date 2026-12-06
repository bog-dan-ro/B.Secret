// SPDX-License-Identifier: GPL-3.0-or-later
#include "Prompter.hpp"

#include <cerrno>
#include <sys/socket.h>

namespace bsecret::core {

Result<std::unique_ptr<Prompter>> Prompter::create(Fd fd)
{
    auto rx = secureArena().allocate(proto::kMaxMessage);
    auto tx = secureArena().allocate(proto::kMaxMessage);
    if (!rx || !tx)
        return fail(Errc::ArenaFull);
    return std::unique_ptr<Prompter>(new Prompter(std::move(fd), std::move(*rx), std::move(*tx)));
}

Result<void> Prompter::send(ByteView message)
{
    const bool sent =
            ::send(m_fd.get(), message.data(), message.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(message.size());
    const int error = errno;
    bsecret::wipe(m_tx.span().first(message.size()));
    if (!sent)
        return fail(Errc::System, error);
    return {};
}

Result<proto::Answer> Prompter::ask(const proto::Prompt &prompt)
{
    if (std::holds_alternative<proto::StateNote>(prompt))
        return fail(Errc::Malformed); // a note has no answer: note()
    const uint32_t id = m_next++;
    auto message = proto::encodePrompt(m_tx.span(), id, prompt);
    if (!message)
        return std::unexpected(message.error());
    if (auto sent = send(*message); !sent)
        return std::unexpected(sent.error());

    iovec iov{ m_rx.data(), m_rx.size() };
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    const ssize_t n = recvmsg(m_fd.get(), &msg, MSG_CMSG_CLOEXEC);
    if (n < 0)
        return fail(Errc::System, errno);
    if (n == 0)
        return fail(Errc::System, ECONNRESET); // B.QS closed the channel
    if (msg.msg_flags & MSG_TRUNC)
        return fail(Errc::TooLarge);
    auto answer = proto::decodeAnswer(ByteView(m_rx.data(), static_cast<size_t>(n)));
    if (!answer)
        return std::unexpected(answer.error());
    if (answer->header.id != id || answer->header.type != proto::typeOf(prompt))
        return fail(Errc::Malformed);
    if (answer->status)
        return std::unexpected(*answer->status);
    return answer->answer;
}

void Prompter::note(bool locked)
{
    if (auto message = proto::encodePrompt(m_tx.span(), 0, proto::StateNote{ locked }))
        (void)send(*message);
}

void Prompter::wipe()
{
    bsecret::wipe(m_rx.span());
}

} // namespace bsecret::core
