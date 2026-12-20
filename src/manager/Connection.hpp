// SPDX-License-Identifier: GPL-3.0-or-later
// The manager's connection to bsecretd (docs/protocols.md §1): the native socket, without blocking the window — an
// unlock can wait a minute for the card PIN in B.QS's prompt. One request on the wire at a time, the rest queued.
#pragma once

#include "proto/Native.hpp"

#include <QObject>

#include <deque>
#include <functional>
#include <vector>

class QSocketNotifier;

namespace bsecret::manager {

class Connection : public QObject
{
    Q_OBJECT
public:
    // The reply, decoded: its views point into the receive buffer, valid only during the callback. A transport
    // failure (no broker, connection lost) comes as an error.
    using Done = std::function<void(const Result<proto::DecodedReply> &)>;

    explicit Connection(QObject *parent = nullptr);
    ~Connection() override;

    // $XDG_RUNTIME_DIR/bsecret/socket; false if B.Secret is not running in this session.
    bool open();
    bool isOpen() const { return m_fd >= 0; }
    bool busy() const { return !m_queue.empty(); }

    // The request is encoded at once (its views need not outlive the call); done runs when the reply arrives.
    void call(const proto::Request &request, Done done);

Q_SIGNALS:
    void closed();

private:
    struct Pending
    {
        std::vector<uint8_t> message;
        uint16_t op = 0;
        uint32_t id = 0;
        Done done;
    };
    void send();
    void receive();
    void fail(Error error);

    int m_fd = -1;
    QSocketNotifier *m_notifier = nullptr;
    std::deque<Pending> m_queue; // the front one is on the wire once sent
    bool m_onWire = false;
    std::vector<uint8_t> m_rx;
    uint32_t m_next = 1;
};

} // namespace bsecret::manager
