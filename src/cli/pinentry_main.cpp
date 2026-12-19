// SPDX-License-Identifier: GPL-3.0-or-later
// pinentry-bsecret: a pinentry for gpg-agent in a B.QS session (handoff 05, A): `pinentry-program
// /usr/bin/pinentry-bsecret` in gpg-agent.conf. Speaks Assuan on stdin/stdout (Pinentry.hpp); each GETPIN,
// CONFIRM or MESSAGE becomes a native Ask that B.QS draws with the requester above it. Options on the
// command line (--display, --ttyname, ...) are accepted and ignored.
#include "Client.hpp"
#include "Pinentry.hpp"

#include <memory>
#include <string>
#include <unistd.h>

using namespace bsecret;

int main()
{
    std::unique_ptr<cli::Client> client;
    auto ask = [&](const proto::AskRequest &r) -> Result<pinentry::Answer> {
        if (!client) {
            auto connected = cli::Client::connect();
            if (!connected)
                return std::unexpected(connected.error());
            client = std::move(*connected);
        }
        auto reply = client->call(r);
        if (!reply)
            return std::unexpected(reply.error());
        if (reply->status)
            return std::unexpected(*reply->status);
        const auto &a = std::get<proto::AskReply>(reply->body);
        return pinentry::Answer{ a.yes, a.value };
    };
    auto write = [](ByteView b) {
        while (!b.empty()) {
            const ssize_t n = ::write(STDOUT_FILENO, b.data(), b.size());
            if (n <= 0)
                return;
            b = b.subspan(static_cast<size_t>(n));
        }
    };
    pinentry::Session session(ask, write);
    session.greet();

    // Requests carry no secrets (a pinentry only sends them), so plain buffers do.
    std::string line;
    bool dropping = false;
    char buf[4096];
    for (;;) {
        const ssize_t n = read(STDIN_FILENO, buf, sizeof buf);
        if (n <= 0)
            return 0;
        for (ssize_t i = 0; i < n; ++i) {
            if (buf[i] != '\n') {
                if (!dropping && line.size() < pinentry::kMaxLine)
                    line.push_back(buf[i]);
                else
                    dropping = true;
                continue;
            }
            if (dropping)
                session.tooLong();
            else if (!session.line(line))
                return 0;
            line.clear();
            dropping = false;
        }
    }
}
