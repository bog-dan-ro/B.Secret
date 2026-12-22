// SPDX-License-Identifier: GPL-3.0-or-later
#include "PcscTransport.hpp"

#include <cstring>

namespace bsecret::piv {

Result<void> PcscTransport::open()
{
    close(true);
    auto failWith = [this](LONG code) {
        close(false);
        return fail(Errc::Transport, code);
    };
    LONG rv = SCardEstablishContext(SCARD_SCOPE_SYSTEM, nullptr, nullptr, &m_context);
    if (rv != SCARD_S_SUCCESS) {
        m_context = 0;
        return fail(Errc::Transport, rv);
    }
    char readers[2048];
    DWORD length = sizeof readers;
    rv = SCardListReaders(m_context, nullptr, readers, &length);
    if (rv == SCARD_E_NO_READERS_AVAILABLE) {
        close(false);
        return fail(Errc::NotFound); // no reader at all
    }
    if (rv != SCARD_S_SUCCESS || length > sizeof readers || length == 0)
        return failWith(rv);
    readers[sizeof readers - 1] = 0;
    const char *reader = nullptr;
    for (const char *r = readers; *r && !reader; r += std::strlen(r) + 1) {
        if (m_readerName.empty() || std::strstr(r, m_readerName.c_str()))
            reader = r;
    }
    if (!reader) {
        close(false);
        return fail(Errc::NotFound, SCARD_E_UNKNOWN_READER); // not the reader this transport is for
    }
    m_reader = reader;

    DWORD protocol = 0;
    rv = SCardConnect(m_context, reader, SCARD_SHARE_EXCLUSIVE, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1, &m_card,
                      &protocol);
    m_exclusive = rv == SCARD_S_SUCCESS;
    if (rv == SCARD_E_SHARING_VIOLATION)
        rv = SCardConnect(m_context, reader, SCARD_SHARE_SHARED, SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1, &m_card,
                          &protocol);
    if (rv != SCARD_S_SUCCESS) {
        m_card = 0;
        return failWith(rv);
    }
    m_pci = protocol == SCARD_PROTOCOL_T1 ? SCARD_PCI_T1 : SCARD_PCI_T0;
    rv = SCardBeginTransaction(m_card);
    if (rv != SCARD_S_SUCCESS)
        return failWith(rv);
    m_transaction = true;
    return {};
}

Result<size_t> PcscTransport::transmit(ByteView command, std::span<uint8_t> response)
{
    if (!m_transaction)
        return fail(Errc::Transport, SCARD_E_NOT_TRANSACTED);
    DWORD length = static_cast<DWORD>(response.size());
    const LONG rv = SCardTransmit(m_card, m_pci, command.data(), static_cast<DWORD>(command.size()), nullptr,
                                  response.data(), &length);
    if (rv != SCARD_S_SUCCESS)
        return fail(Errc::Transport, rv);
    return length;
}

Result<uint32_t> PcscTransport::presence()
{
    if (m_reader.empty())
        return fail(Errc::Unsupported); // no session yet: no reader to watch
    if (!m_watch && SCardEstablishContext(SCARD_SCOPE_SYSTEM, nullptr, nullptr, &m_watch) != SCARD_S_SUCCESS) {
        m_watch = 0;
        return fail(Errc::Transport);
    }
    SCARD_READERSTATE state{};
    state.szReader = m_reader.c_str();
    state.dwCurrentState = SCARD_STATE_UNAWARE;
    const LONG rv = SCardGetStatusChange(m_watch, 0, &state, 1);
    if (rv == SCARD_E_UNKNOWN_READER)
        return fail(Errc::NotFound);
    if (rv != SCARD_S_SUCCESS) {
        unwatch(); // pcscd gone or restarted: a new context next time
        return fail(Errc::Transport, rv);
    }
    if (!(state.dwEventState & SCARD_STATE_PRESENT))
        return fail(Errc::NotFound);
    return static_cast<uint32_t>((state.dwEventState >> 16) & 0xffff);
}

void PcscTransport::unwatch()
{
    if (m_watch)
        SCardReleaseContext(m_watch);
    m_watch = 0;
}

void PcscTransport::close(bool reset)
{
    if (m_transaction)
        SCardEndTransaction(m_card, reset ? SCARD_RESET_CARD : SCARD_LEAVE_CARD);
    if (m_card)
        SCardDisconnect(m_card, SCARD_LEAVE_CARD);
    if (m_context)
        SCardReleaseContext(m_context);
    m_transaction = false;
    m_card = m_context = 0;
    m_pci = nullptr;
}

} // namespace bsecret::piv
