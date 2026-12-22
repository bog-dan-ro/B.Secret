// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "base/Bytes.hpp"
#include "base/Error.hpp"

#include <span>

namespace bsecret::piv {

// A card session: open, any number of APDUs, close.
class ApduTransport
{
public:
    virtual ~ApduTransport() = default;

    // Connects and begins a transaction: until close() no other PC/SC client's APDU reaches the card. NotFound when
    // there is no reader; another error when there is one without a card, or it cannot be reached.
    virtual Result<void> open() = 0;
    // One command APDU; writes the response (data || SW1 SW2) into response and returns its length.
    virtual Result<size_t> transmit(ByteView command, std::span<uint8_t> response) = 0;
    // Ends the session. reset: the card is reset while the transaction still holds it, so a
    // verified PIN never outlives the session.
    virtual void close(bool reset) = 0;

    // For the lock on card removal: the card in the reader the last session used, as the reader's count of
    // insertions and removals while a card is in it; NotFound when none is (or the reader is gone);
    // Unsupported for a transport that cannot tell. Opens no card session.
    virtual Result<uint32_t> presence() { return fail(Errc::Unsupported); }
    // Releases what presence() keeps open.
    virtual void unwatch() { }
};

} // namespace bsecret::piv
