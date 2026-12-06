// SPDX-License-Identifier: GPL-3.0-or-later
// A native API client (docs/protocols.md §1): one connection to $XDG_RUNTIME_DIR/bsecret/socket, one
// request at a time. Both buffers are in the SecureArena: a request can carry a value to store, a reply
// a released value.
#pragma once

#include "base/Fd.hpp"
#include "base/SecureArena.hpp"
#include "proto/Native.hpp"

#include <memory>

namespace bsecret::cli {

class Client
{
public:
    static Result<std::unique_ptr<Client>> connect();

    // The decoded reply: its views point into the client's buffer, valid until the next call.
    Result<proto::DecodedReply> call(const proto::Request &request);

private:
    Client(Fd fd, SecureBuffer tx, SecureBuffer rx) : m_fd(std::move(fd)), m_tx(std::move(tx)), m_rx(std::move(rx)) { }

    Fd m_fd;
    SecureBuffer m_tx;
    SecureBuffer m_rx;
    uint32_t m_next = 1;
};

} // namespace bsecret::cli
