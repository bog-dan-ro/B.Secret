// SPDX-License-Identifier: GPL-3.0-or-later
// The core's end of the prompt channel (docs/protocols.md §3): the socketpair B.QS hands it as fd 3.
// One prompt at a time, blocking until B.QS answers; answers are received into the SecureArena.
#pragma once

#include "base/Fd.hpp"
#include "base/SecureArena.hpp"
#include "proto/Prompt.hpp"

#include <memory>
#include <vector>

namespace bsecret::core {

class Prompter
{
public:
    static Result<std::unique_ptr<Prompter>> create(Fd fd);

    // Sends an Unlock or Consent prompt and waits for B.QS's answer to it. A PIN in the answer is a
    // view into the receive buffer: valid until wipe() or the next ask(). B.QS answering with a status
    // (it cannot show the prompt) is returned as that error.
    Result<proto::Answer> ask(const proto::Prompt &prompt);
    // Sends a State note; no answer. Best effort: a failure here does not change the vault's state.
    void note(bool locked);
    // Wipes the receive buffer (the last PIN).
    void wipe();

private:
    Prompter(Fd fd, SecureBuffer rx) : m_fd(std::move(fd)), m_rx(std::move(rx)) { }
    Result<void> send(ByteView message);

    Fd m_fd;
    SecureBuffer m_rx;
    std::vector<uint8_t> m_tx = std::vector<uint8_t>(proto::kMaxMessage); // prompts carry no secrets
    uint32_t m_next = 1;
};

} // namespace bsecret::core
