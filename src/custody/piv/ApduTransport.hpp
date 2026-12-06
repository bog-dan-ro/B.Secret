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

    // Connects and begins a transaction: until close() no other PC/SC client's APDU reaches the card.
    virtual Result<void> open() = 0;
    // One command APDU; writes the response (data || SW1 SW2) into response and returns its length.
    virtual Result<size_t> transmit(ByteView command, std::span<uint8_t> response) = 0;
    // Ends the session. reset: the card is reset while the transaction still holds it, so a
    // verified PIN never outlives the session.
    virtual void close(bool reset) = 0;
};

} // namespace bsecret::piv
