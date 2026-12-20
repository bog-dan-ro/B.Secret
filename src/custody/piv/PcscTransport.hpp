// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "ApduTransport.hpp"

#include <PCSC/winscard.h>
#include <string>

namespace bsecret::piv {

// libpcsclite. Connects EXCLUSIVE, else SHARED (a long-running pcscd refuses EXCLUSIVE), and
// always works inside a transaction. close(reset) is SCardEndTransaction(SCARD_RESET_CARD) then
// SCardDisconnect(SCARD_LEAVE_CARD): pcsc-lite resets the card there before releasing the lock,
// whereas SCardDisconnect(SCARD_RESET_CARD) releases first and resets after, a window in which
// another client's queued APDU runs on the verified PIN.
class PcscTransport final : public ApduTransport
{
public:
    // The first reader whose name contains readerName; empty: the first reader.
    explicit PcscTransport(std::string readerName = {}) : m_readerName(std::move(readerName)) { }
    PcscTransport(const PcscTransport &) = delete;
    PcscTransport &operator=(const PcscTransport &) = delete;
    ~PcscTransport() override
    {
        close(true); // a session left open is ended with a reset
        unwatch();
    }

    Result<void> open() override;
    Result<size_t> transmit(ByteView command, std::span<uint8_t> response) override;
    void close(bool reset) override;
    // The reader's state word (SCardGetStatusChange, no wait) on a context kept open until unwatch(): about
    // 0.15 ms on the blade, against 17 ms with a new context each time. Its high 16 bits are pcsc-lite's
    // count of the reader's card events.
    Result<uint32_t> presence() override;
    void unwatch() override;

    // Whether the last session got an EXCLUSIVE connection.
    bool exclusive() const { return m_exclusive; }

private:
    std::string m_readerName;
    std::string m_reader; // the reader the last session used
    SCARDCONTEXT m_context = 0;
    SCARDCONTEXT m_watch = 0;
    SCARDHANDLE m_card = 0;
    const SCARD_IO_REQUEST *m_pci = nullptr;
    bool m_transaction = false;
    bool m_exclusive = false;
};

} // namespace bsecret::piv
