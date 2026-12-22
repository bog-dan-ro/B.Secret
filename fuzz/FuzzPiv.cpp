// SPDX-License-Identifier: GPL-3.0-or-later
// libFuzzer target for what a malicious or broken card answers (docs/hardening.md): a transport that
// hands out fuzzer-chosen responses (u16 big-endian length || bytes, each), whatever the command, to
// readSlotKey, pinTries and unwrap (the recorded test card's slot 83 recipient, PIN 123456), and the manager's card
// operations — cardState, pukTries, changePin, generate (the factory 3DES management key) — so the 61xx GET RESPONSE
// chaining, the TLV walk, GET METADATA, the counters, the 9B witness and proof and the GENERATE answer run on them.
// Seeds: the responses of every recorded session in tests/apdu/ (bsecret-fuzz-seeds).
#include "custody/piv/Piv.hpp"

#include <algorithm>
#include <string_view>

using namespace bsecret;

namespace {

class FuzzTransport final : public piv::ApduTransport
{
public:
    explicit FuzzTransport(ByteView in) : m_in(in) { }
    Result<void> open() override { return {}; }
    Result<size_t> transmit(ByteView, std::span<uint8_t> response) override
    {
        if (m_in.size() < 2)
            return fail(Errc::Transport);
        const size_t n = static_cast<size_t>(m_in[0]) << 8 | m_in[1];
        m_in = m_in.subspan(2);
        if (n > m_in.size() || n > response.size())
            return fail(Errc::Transport);
        std::copy_n(m_in.begin(), n, response.begin());
        m_in = m_in.subspan(n);
        return n;
    }
    void close(bool) override { }

private:
    ByteView m_in;
};

Bytes fromHex(std::string_view hex)
{
    const auto nibble = [](char c) { return static_cast<uint8_t>(c <= '9' ? c - '0' : c - 'a' + 10); };
    Bytes out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
        out.push_back(static_cast<uint8_t>(nibble(hex[i]) << 4 | nibble(hex[i + 1])));
    return out;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const vault::Recipient recipient{
        vault::kTypePivP384, 0,
        fromHex("8314046c30049c36bc7a66f21d091019c6a95626b7608de5b24d4e4356dcb7b68396a31dcd354431bb4b3f505292be531518"
                "fe829c94f37dcb597bea1341fe0dd4a7702a6667e96c90a2ab6d249b69dfb2ba4211c38286dc2dff4ced3158543dc0b32704"
                "7972492d9b767d0dad70d3206bb8f4a4a989f1db92b9dd119b42df54e0c261653ebbfb39bc1905d31188d7c55d4ebbee823a"
                "f925691474d88ef6de6167998ad09fffe6a898b185b25b6a24c41ba5df925850ccba9c1ed69d63bbbb5790e3133e096c6976"
                "6520746573747e4ec59893f851a7d8877a89e3e4301d721f74b86357c897206629fc61114bc3812053f63413a978a2f48cef"
                "2700aff3f8c8521d24013a684ed839b471a978d3a9c9ed8a6899705a")
    };
    static const vault::VaultId id = [] {
        vault::VaultId v{};
        std::ranges::copy(fromHex("922371f6ccd6897ff4d99dd2da4f770a"), v.begin());
        return v;
    }();
    static constexpr uint8_t kPin[] = { '1', '2', '3', '4', '5', '6' };
    FuzzTransport card(ByteView(data, size));
    (void)piv::readSlotKey(card, 0x83);
    (void)piv::pinTries(card);
    (void)piv::unwrap(card, kPin, 5, recipient, id);
    (void)piv::cardState(card);
    (void)piv::pukTries(card);
    static constexpr uint8_t kNew[] = { '2', '4', '6', '8', '1', '3', '5', '7' };
    (void)piv::changePin(card, piv::PinChange::Pin, kPin, kNew, 5);
    (void)piv::changePin(card, piv::PinChange::Unblock, kNew, kPin, 3);
    static constexpr uint8_t kKey[] = { 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8 };
    static constexpr uint8_t kChallenge[] = { 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8 };
    (void)piv::generate(card, 0x85, piv::kAlg3Des, kKey, kChallenge);
    return 0;
}
