// SPDX-License-Identifier: GPL-3.0-or-later
#include "Piv.hpp"

#include <algorithm>
#include <optional>

namespace bsecret::piv {

namespace {

constexpr uint8_t kSelectPiv[] = { 0x00, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00,
                                   0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00 };
constexpr uint8_t kEmptyVerify[] = { 0x00, 0x20, 0x00, 0x80 };
constexpr uint8_t kPinRef = 0x80;
constexpr size_t kPinMax = 8;
constexpr uint16_t kOk = 0x9000;
constexpr uint16_t kBlocked = 0x6983;

struct Reply
{
    uint16_t sw = 0;
    size_t length = 0; // data bytes written to out
};

// One command, following 61xx with GET RESPONSE. Responses pass through the arena: the
// GENERAL AUTHENTICATE answer is the ECDH secret.
Result<Reply> exchange(ApduTransport &card, ByteView command, std::span<uint8_t> out)
{
    auto buffer = secureArena().allocate(258);
    if (!buffer)
        return std::unexpected(buffer.error());
    uint8_t getResponse[] = { 0x00, 0xC0, 0x00, 0x00, 0x00 };
    Reply reply;
    for (int chained = 0; chained < 16; ++chained) {
        auto n = card.transmit(command, buffer->span());
        if (!n)
            return std::unexpected(n.error());
        if (*n < 2 || *n > buffer->size())
            return fail(Errc::Malformed);
        const size_t data = *n - 2;
        reply.sw = static_cast<uint16_t>(buffer->data()[data] << 8 | buffer->data()[data + 1]);
        if (data > out.size() - reply.length)
            return fail(Errc::TooLarge);
        std::copy_n(buffer->data(), data, out.data() + reply.length);
        reply.length += data;
        if (reply.sw >> 8 != 0x61)
            return reply;
        getResponse[4] = static_cast<uint8_t>(reply.sw);
        command = getResponse;
    }
    return fail(Errc::Malformed);
}

// Runs fn inside one card session; the session ends (with a reset if asked) whatever fn returns.
template <typename F>
auto inSession(ApduTransport &card, bool reset, F fn) -> decltype(fn())
{
    if (auto opened = card.open(); !opened)
        return std::unexpected(opened.error());
    auto result = fn();
    card.close(reset);
    return result;
}

Result<void> select(ApduTransport &card)
{
    uint8_t out[256];
    auto r = exchange(card, kSelectPiv, out);
    if (!r)
        return std::unexpected(r.error());
    return r->sw == kOk ? Result<void>{} : fail(Errc::CardStatus, r->sw);
}

// SW of an empty VERIFY as tries left: 63Cx -> x, 9000 -> kPinVerified, 6983 -> blocked.
Result<int> emptyVerify(ApduTransport &card)
{
    uint8_t out[16];
    auto r = exchange(card, kEmptyVerify, out);
    if (!r)
        return std::unexpected(r.error());
    if (r->sw == kOk)
        return kPinVerified;
    if (r->sw == kBlocked || r->sw == 0x63C0)
        return fail(Errc::PinBlocked);
    if ((r->sw & 0xFFF0) == 0x63C0)
        return r->sw & 0x0F;
    return fail(Errc::CardStatus, r->sw);
}

// One-byte-tag BER-TLV at the top level of data.
std::optional<ByteView> findTlv(ByteView data, uint8_t tag)
{
    Reader in(data);
    while (in.remaining() >= 2) {
        const uint8_t t = in.u8();
        size_t length = in.u8();
        if (length == 0x81) {
            length = in.u8();
        } else if (length == 0x82) {
            const size_t high = in.u8();
            length = high << 8 | in.u8();
        } else if (length > 0x82) {
            return std::nullopt;
        }
        const ByteView value = in.bytes(length);
        if (!in.ok())
            return std::nullopt;
        if (t == tag)
            return value;
    }
    return std::nullopt;
}

Result<SecureBuffer> kekFor(ByteView shared, ByteView ephemeralPoint, const vault::VaultId &id, uint8_t slot)
{
    auto kek = secureArena().allocate(crypto::kKeySize);
    if (!kek)
        return kek;
    Writer info;
    info.bytes(view("B.Secret v1 piv"));
    info.bytes(id);
    info.u8(slot);
    crypto::hkdf(kek->span(), shared, ephemeralPoint, info.data());
    return kek;
}

bool retiredSlot(uint8_t slot)
{
    return slot >= vault::kFirstRetiredSlot && slot <= vault::kLastRetiredSlot;
}

} // namespace

Result<SlotKey> readSlotKey(ApduTransport &card, uint8_t slot)
{
    if (!retiredSlot(slot))
        return fail(Errc::Policy);
    uint8_t metadata[512];
    auto reply = inSession(card, false, [&]() -> Result<Reply> {
        if (auto selected = select(card); !selected)
            return std::unexpected(selected.error());
        const uint8_t command[] = { 0x00, 0xF7, 0x00, slot };
        return exchange(card, command, metadata);
    });
    if (!reply)
        return std::unexpected(reply.error());
    if (reply->sw != kOk)
        return fail(Errc::CardStatus, reply->sw);
    const ByteView data(metadata, reply->length);
    const auto alg = findTlv(data, 0x01);
    const auto publicKey = findTlv(data, 0x04);
    const auto point = publicKey ? findTlv(*publicKey, 0x86) : std::nullopt;
    if (!alg || alg->size() != 1 || (*alg)[0] != vault::kAlgP256 || !point || point->size() != crypto::kP256PointSize)
        return fail(Errc::Unsupported);
    SlotKey key{ slot, vault::kAlgP256, {} };
    std::ranges::copy(*point, key.point.begin());
    if (!crypto::p256Valid(key.point))
        return fail(Errc::Malformed);
    return key;
}

Result<int> pinTries(ApduTransport &card)
{
    return inSession(card, false, [&]() -> Result<int> {
        if (auto selected = select(card); !selected)
            return std::unexpected(selected.error());
        return emptyVerify(card);
    });
}

Result<vault::Recipient> wrap(const SlotKey &key, ByteView label, const vault::VaultId &id, crypto::Key master)
{
    if (key.alg != vault::kAlgP256)
        return fail(Errc::Unsupported);
    if (!retiredSlot(key.slot))
        return fail(Errc::Policy);
    if (label.size() > vault::kMaxLabel)
        return fail(Errc::Malformed);
    std::array<uint8_t, crypto::kP256PointSize> ephemeral;
    auto shared = secureArena().allocate(crypto::kP256SecretSize);
    if (!shared)
        return std::unexpected(shared.error());
    if (!crypto::p256Ephemeral(key.point, ephemeral, shared->span().first<crypto::kP256SecretSize>()))
        return fail(Errc::Malformed);
    auto kek = kekFor(shared->span(), ephemeral, id, key.slot);
    if (!kek)
        return std::unexpected(kek.error());
    const Bytes prefix = vault::pivPrefix({ key.slot, key.alg, key.point, ephemeral, label });
    return vault::wrapMaster(vault::kTypePivP256, prefix, id, kek->span().first<crypto::kKeySize>(), master);
}

Result<SecureBuffer> unwrap(ApduTransport &card, ByteView pin, int triesShown, const vault::Recipient &r,
                            const vault::VaultId &id)
{
    const auto body = vault::parsePiv(r);
    if (!body)
        return fail(Errc::NotFound);
    if (body->alg != vault::kAlgP256)
        return fail(Errc::Unsupported); // P-384 (type 2) has no custody yet
    if (pin.size() < 6 || pin.size() > kPinMax)
        return fail(Errc::Malformed);
    if (!crypto::p256Valid(body->ephemeralPoint.first<crypto::kP256PointSize>()))
        return fail(Errc::Malformed); // never send the card a point off the curve

    auto verify = secureArena().allocate(5 + kPinMax);
    auto response = secureArena().allocate(256);
    if (!verify || !response)
        return fail(Errc::ArenaFull);
    const uint8_t header[] = { 0x00, 0x20, 0x00, kPinRef, kPinMax };
    std::ranges::copy(header, verify->data());
    std::fill_n(verify->data() + 5, kPinMax, uint8_t{ 0xFF });
    std::ranges::copy(pin, verify->data() + 5);

    // 00 87 alg slot Lc { 7C L { 82 00 (response placeholder) 85 L <ephemeral point> } } Le
    constexpr uint8_t kInner = 2 + 2 + crypto::kP256PointSize;
    Writer ga;
    for (uint8_t b : { uint8_t{ 0x00 }, uint8_t{ 0x87 }, body->alg, body->slot, uint8_t{ 2 + kInner }, uint8_t{ 0x7C },
                       kInner, uint8_t{ 0x82 }, uint8_t{ 0x00 }, uint8_t{ 0x85 }, uint8_t{ crypto::kP256PointSize } })
        ga.u8(b);
    ga.bytes(body->ephemeralPoint);
    ga.u8(0x00);

    auto shared = inSession(card, true, [&]() -> Result<ByteView> {
        if (auto selected = select(card); !selected)
            return std::unexpected(selected.error());
        auto tries = emptyVerify(card);
        if (!tries)
            return std::unexpected(tries.error());
        if (*tries != triesShown)
            return fail(Errc::Policy, *tries);
        auto verified = exchange(card, verify->span(), response->span());
        if (!verified)
            return std::unexpected(verified.error());
        if (verified->sw == kBlocked || verified->sw == 0x63C0)
            return fail(Errc::PinBlocked);
        if ((verified->sw & 0xFFF0) == 0x63C0)
            return fail(Errc::PinRefused, verified->sw & 0x0F);
        if (verified->sw != kOk)
            return fail(Errc::CardStatus, verified->sw);
        auto answer = exchange(card, ga.data(), response->span());
        if (!answer)
            return std::unexpected(answer.error());
        if (answer->sw != kOk)
            return fail(Errc::CardStatus, answer->sw);
        const auto dynamic = findTlv(response->span().first(answer->length), 0x7C);
        const auto secret = dynamic ? findTlv(*dynamic, 0x82) : std::nullopt;
        if (!secret || secret->size() != crypto::kP256SecretSize)
            return fail(Errc::Malformed);
        return *secret;
    });
    verify->reset();
    if (!shared)
        return std::unexpected(shared.error());
    auto kek = kekFor(*shared, body->ephemeralPoint, id, body->slot);
    response->reset();
    if (!kek)
        return std::unexpected(kek.error());
    return vault::unwrapMaster(r, id, kek->span().first<crypto::kKeySize>());
}

} // namespace bsecret::piv
