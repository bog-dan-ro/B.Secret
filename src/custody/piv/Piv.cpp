// SPDX-License-Identifier: GPL-3.0-or-later
#include "Piv.hpp"

#include <algorithm>
#include <optional>

namespace bsecret::piv {

namespace {

constexpr uint8_t kSelectPiv[] = { 0x00, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00,
                                   0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00 };
constexpr uint8_t kPinRef = 0x80;
constexpr uint8_t kPukRef = 0x81;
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

// SW of an empty VERIFY of a reference (no try spent) as tries left: 63Cx -> x, 6983 -> 0, 9000 -> kTriesUnknown (left
// verified); anything else is CardStatus.
Result<int> triesOf(ApduTransport &card, uint8_t ref)
{
    uint8_t out[16];
    const uint8_t command[] = { 0x00, 0x20, 0x00, ref };
    auto r = exchange(card, command, out);
    if (!r)
        return std::unexpected(r.error());
    if (r->sw == kOk)
        return kTriesUnknown;
    if (r->sw == kBlocked)
        return 0;
    if ((r->sw & 0xFFF0) == 0x63C0)
        return r->sw & 0x0F;
    return fail(Errc::CardStatus, r->sw);
}

// The PIN's tries for unwrap and signAuth: 9000 -> kPinVerified, none left -> PinBlocked.
Result<int> emptyVerify(ApduTransport &card)
{
    static_assert(kPinVerified == kTriesUnknown);
    auto tries = triesOf(card, kPinRef);
    if (tries && *tries == 0)
        return fail(Errc::PinBlocked);
    return tries;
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

// GET METADATA of a key reference inside an open session; its data lands in out.
Result<Reply> metadataOf(ApduTransport &card, uint8_t ref, std::span<uint8_t> out)
{
    const uint8_t command[] = { 0x00, 0xF7, 0x00, ref };
    return exchange(card, command, out);
}

// The algorithm of a GET METADATA answer: 0 when it names none (an empty slot).
uint8_t algorithmIn(ByteView metadata)
{
    const auto alg = findTlv(metadata, 0x01);
    return alg && alg->size() == 1 ? (*alg)[0] : 0;
}

// A slot's algorithm inside an open session: 0 for an empty one (no algorithm, or 6A88); a slot the card does not
// have (6A86) or another status is CardStatus.
Result<uint8_t> slotAlgorithm(ApduTransport &card, uint8_t ref)
{
    uint8_t metadata[512];
    auto reply = metadataOf(card, ref, metadata);
    if (!reply)
        return std::unexpected(reply.error());
    if (reply->sw == 0x6A88)
        return uint8_t{ 0 };
    if (reply->sw != kOk)
        return fail(Errc::CardStatus, reply->sw);
    return algorithmIn(ByteView(metadata, reply->length));
}

// The PUK's tries inside an open session: YubiKey's GET METADATA tag 06 is (total, left); PivApplet 0.9.0's is the
// total alone, and its empty VERIFY of the PUK (63Cx) gives what is left at no cost. kTriesUnknown when neither says.
Result<int> pukCount(ApduTransport &card)
{
    uint8_t metadata[64];
    auto reply = metadataOf(card, kPukRef, metadata);
    if (!reply)
        return std::unexpected(reply.error());
    if (reply->sw == kOk) {
        const auto counts = findTlv(ByteView(metadata, reply->length), 0x06);
        if (counts && counts->size() == 2)
            return (*counts)[1];
    }
    auto tries = triesOf(card, kPukRef);
    if (!tries && tries.error().code == Errc::CardStatus)
        return kTriesUnknown; // no VERIFY of the PUK on this card
    return tries;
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

// GET METADATA of any slot; the public entry points decide which slots may be asked for.
Result<SlotKey> readKey(ApduTransport &card, uint8_t slot)
{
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
    if (!alg || alg->size() != 1 || (*alg)[0] != vault::kAlgP384 || !point || point->size() != crypto::kP384PointSize)
        return fail(Errc::Unsupported, alg && alg->size() == 1 ? (*alg)[0] : 0); // e.g. a P-256 key (0x11)
    SlotKey key{ slot, vault::kAlgP384, {} };
    std::ranges::copy(*point, key.point.begin());
    if (!crypto::p384Valid(key.point))
        return fail(Errc::Malformed);
    return key;
}

// VERIFY with pin (padded to 8 bytes with FF) inside an open session; the reply SW as an error.
Result<void> verifyPin(ApduTransport &card, ByteView pin)
{
    auto verify = secureArena().allocate(5 + kPinMax);
    auto response = secureArena().allocate(16);
    if (!verify || !response)
        return fail(Errc::ArenaFull);
    const uint8_t header[] = { 0x00, 0x20, 0x00, kPinRef, kPinMax };
    std::ranges::copy(header, verify->data());
    std::fill_n(verify->data() + 5, kPinMax, uint8_t{ 0xFF });
    std::ranges::copy(pin, verify->data() + 5);
    auto verified = exchange(card, verify->span(), response->span());
    if (!verified)
        return std::unexpected(verified.error());
    if (verified->sw == kBlocked || verified->sw == 0x63C0)
        return fail(Errc::PinBlocked);
    if ((verified->sw & 0xFFF0) == 0x63C0)
        return fail(Errc::PinRefused, verified->sw & 0x0F);
    if (verified->sw != kOk)
        return fail(Errc::CardStatus, verified->sw);
    return {};
}

} // namespace

Result<SlotKey> readSlotKey(ApduTransport &card, uint8_t slot)
{
    if (!retiredSlot(slot))
        return fail(Errc::Policy);
    return readKey(card, slot);
}

Result<CardState> cardState(ApduTransport &card)
{
    static constexpr uint8_t kSlots[] = { 0x9A, 0x9C, 0x9D, 0x9E };
    return inSession(card, false, [&]() -> Result<CardState> {
        if (auto selected = select(card); !selected)
            return std::unexpected(selected.error());
        CardState state;
        auto pin = triesOf(card, kPinRef);
        if (!pin)
            return std::unexpected(pin.error());
        auto puk = pukCount(card);
        if (!puk)
            return std::unexpected(puk.error());
        state.pinTries = *pin;
        state.pukTries = *puk;
        uint8_t metadata[512];
        auto key = metadataOf(card, kManagementKey, metadata);
        if (!key)
            return std::unexpected(key.error());
        if (key->sw == kOk) {
            const ByteView data(metadata, key->length);
            state.keyAlg = algorithmIn(data);
            if (const auto flag = findTlv(data, 0x05); flag && flag->size() == 1)
                state.keyDefault = (*flag)[0] == 1;
        }
        const auto look = [&](uint8_t slot) -> Result<void> {
            auto alg = slotAlgorithm(card, slot);
            if (!alg && alg.error().code == Errc::CardStatus && alg.error().detail == 0x6A86)
                return {}; // a slot this card does not have
            if (!alg)
                return std::unexpected(alg.error());
            state.slots.push_back({ slot, *alg });
            return {};
        };
        for (const uint8_t slot : kSlots) {
            if (auto looked = look(slot); !looked)
                return std::unexpected(looked.error());
        }
        for (unsigned slot = vault::kFirstRetiredSlot; slot <= vault::kLastRetiredSlot; ++slot) {
            if (auto looked = look(static_cast<uint8_t>(slot)); !looked)
                return std::unexpected(looked.error());
        }
        return state;
    });
}

Result<std::vector<uint8_t>> algorithms(ApduTransport &card, std::span<const uint8_t> refs)
{
    return inSession(card, false, [&]() -> Result<std::vector<uint8_t>> {
        if (auto selected = select(card); !selected)
            return std::unexpected(selected.error());
        std::vector<uint8_t> out;
        for (const uint8_t ref : refs) {
            auto alg = slotAlgorithm(card, ref);
            if (!alg)
                return std::unexpected(alg.error());
            out.push_back(*alg);
        }
        return out;
    });
}

Result<int> pukTries(ApduTransport &card)
{
    return inSession(card, false, [&]() -> Result<int> {
        if (auto selected = select(card); !selected)
            return std::unexpected(selected.error());
        return pukCount(card);
    });
}

Result<void> resetCard(ApduTransport &card)
{
    return inSession(card, true, [] { return Result<void>{}; });
}

Result<void> changePin(ApduTransport &card, PinChange what, ByteView current, ByteView next, int triesShown)
{
    if (current.size() < 6 || current.size() > kPinMax || next.size() < 6 || next.size() > kPinMax)
        return fail(Errc::Malformed);
    if (triesShown == 0)
        return fail(Errc::PinBlocked);
    if (triesShown < 0)
        return fail(Errc::Policy); // no count was shown: the card may be in another client's hands
    auto command = secureArena().allocate(5 + 2 * kPinMax);
    if (!command)
        return std::unexpected(command.error());
    // 00 24 00 80|81 10 <current> <next> (CHANGE REFERENCE DATA) or 00 2C 00 80 10 <PUK> <new PIN> (RESET RETRY
    // COUNTER): 8 + 8 bytes, each padded with FF.
    const uint8_t header[] = { 0x00, what == PinChange::Unblock ? uint8_t{ 0x2C } : uint8_t{ 0x24 }, 0x00,
                               what == PinChange::Puk ? kPukRef : kPinRef, 2 * kPinMax };
    std::ranges::copy(header, command->data());
    std::fill_n(command->data() + 5, 2 * kPinMax, uint8_t{ 0xFF });
    std::ranges::copy(current, command->data() + 5);
    std::ranges::copy(next, command->data() + 5 + kPinMax);
    auto changed = inSession(card, true, [&]() -> Result<void> {
        if (auto selected = select(card); !selected)
            return std::unexpected(selected.error());
        auto tries = what == PinChange::Pin ? triesOf(card, kPinRef) : pukCount(card);
        if (!tries)
            return std::unexpected(tries.error());
        if (*tries != triesShown)
            return fail(Errc::Policy, *tries);
        uint8_t out[16];
        auto r = exchange(card, command->span(), out);
        if (!r)
            return std::unexpected(r.error());
        if (r->sw == kBlocked || r->sw == 0x63C0)
            return fail(Errc::PinBlocked);
        if ((r->sw & 0xFFF0) == 0x63C0)
            return fail(Errc::PinRefused, r->sw & 0x0F);
        if (r->sw != kOk)
            return fail(Errc::CardStatus, r->sw);
        return {};
    });
    command->reset();
    return changed;
}

size_t managementKeySize(uint8_t alg)
{
    switch (alg) {
    case kAlg3Des:
        return 24;
    case kAlgAes128:
        return 16;
    case kAlgAes192:
        return 24;
    case kAlgAes256:
        return 32;
    }
    return 0;
}

Result<SlotKey> generate(ApduTransport &card, uint8_t slot, uint8_t keyAlg, ByteView key, ByteView challenge)
{
    if (!retiredSlot(slot))
        return fail(Errc::Policy);
    const size_t keySize = managementKeySize(keyAlg);
    if (keySize == 0)
        return fail(Errc::Unsupported, keyAlg);
    const auto cipher = keyAlg == kAlg3Des ? crypto::BlockCipher::TripleDes : crypto::BlockCipher::Aes;
    const size_t block = crypto::blockSize(cipher);
    if (key.size() != keySize || (!challenge.empty() && challenge.size() != block))
        return fail(Errc::Malformed);
    auto witness = secureArena().allocate(block); // the card's, decrypted: proves we hold the key
    auto ours = secureArena().allocate(block);
    auto expected = secureArena().allocate(block);
    if (!witness || !ours || !expected)
        return fail(Errc::ArenaFull);
    if (challenge.empty())
        crypto::randomBytes(ours->span());
    else
        std::ranges::copy(challenge, ours->data());
    const auto b = static_cast<uint8_t>(block);
    return inSession(card, true, [&]() -> Result<SlotKey> {
        if (auto selected = select(card); !selected)
            return std::unexpected(selected.error());
        auto held = slotAlgorithm(card, slot);
        if (!held)
            return std::unexpected(held.error());
        if (*held != 0)
            return fail(Errc::Policy, *held); // never over a key: another vault, or another program, may use it
        uint8_t response[512];
        // 00 87 alg 9B 04 7C 02 80 00 00: the card's witness, encrypted with the management key.
        const uint8_t ask[] = { 0x00, 0x87, keyAlg, kManagementKey, 0x04, 0x7C, 0x02, 0x80, 0x00, 0x00 };
        auto first = exchange(card, ask, response);
        if (!first)
            return std::unexpected(first.error());
        if (first->sw != kOk)
            return fail(Errc::CardStatus, first->sw);
        const auto dynamic = findTlv(ByteView(response, first->length), 0x7C);
        const auto sealed = dynamic ? findTlv(*dynamic, 0x80) : std::nullopt;
        if (!sealed || sealed->size() != block || !crypto::blockCipher(cipher, false, key, *sealed, witness->span()))
            return fail(Errc::Malformed);
        // 00 87 alg 9B Lc 7C L { 80 <witness> 81 <our challenge> } 00: the card must answer 82 <challenge encrypted>.
        Writer mutual;
        for (const uint8_t x :
             { uint8_t{ 0x00 }, uint8_t{ 0x87 }, keyAlg, kManagementKey, static_cast<uint8_t>(2 + 2 * (2 + block)),
               uint8_t{ 0x7C }, static_cast<uint8_t>(2 * (2 + block)), uint8_t{ 0x80 }, b })
            mutual.u8(x);
        mutual.bytes(witness->span());
        mutual.u8(0x81);
        mutual.u8(b);
        mutual.bytes(ours->span());
        mutual.u8(0x00);
        auto second = exchange(card, mutual.data(), response);
        if (!second)
            return std::unexpected(second.error());
        if (second->sw == 0x6A80 || second->sw == 0x6982)
            return fail(Errc::AuthFailed, second->sw); // not the card's management key
        if (second->sw != kOk)
            return fail(Errc::CardStatus, second->sw);
        const auto answer = findTlv(ByteView(response, second->length), 0x7C);
        const auto proof = answer ? findTlv(*answer, 0x82) : std::nullopt;
        if (!proof || !crypto::blockCipher(cipher, true, key, ours->span(), expected->span())
            || !crypto::equal(*proof, expected->span()))
            return fail(Errc::AuthFailed); // a card that does not hold the key
        // 00 47 00 slot 05 AC 03 80 01 14 00: a P-384 key; the answer is 7F49 L { 86 61 <point> }.
        const uint8_t make[] = { 0x00, 0x47, 0x00, slot, 0x05, 0xAC, 0x03, 0x80, 0x01, vault::kAlgP384, 0x00 };
        auto made = exchange(card, make, response);
        if (!made)
            return std::unexpected(made.error());
        if (made->sw != kOk)
            return fail(Errc::CardStatus, made->sw);
        // The two-byte tag 7F49: past its first byte, findTlv reads 49 as a one-byte tag.
        const ByteView data(response, made->length);
        const auto publicKey =
                data.size() > 1 && data[0] == 0x7F ? findTlv(data.subspan(1), 0x49) : std::optional<ByteView>{};
        const auto point = publicKey ? findTlv(*publicKey, 0x86) : std::nullopt;
        if (!point || point->size() != crypto::kP384PointSize)
            return fail(Errc::Malformed);
        SlotKey out{ slot, vault::kAlgP384, {} };
        std::ranges::copy(*point, out.point.begin());
        if (!crypto::p384Valid(out.point))
            return fail(Errc::Malformed);
        return out;
    });
}

Result<SlotKey> readAuthKey(ApduTransport &card)
{
    return readKey(card, kAuthSlot);
}

Result<Bytes> signAuth(ApduTransport &card, ByteView pin, int triesShown, std::span<const uint8_t, kSha384Size> digest)
{
    if (pin.size() < 6 || pin.size() > kPinMax)
        return fail(Errc::Malformed);
    // 00 87 14 9A Lc { 7C L { 82 00 (response placeholder) 81 30 <digest> } } Le
    constexpr uint8_t kInner = 2 + 2 + kSha384Size; // 52: short BER lengths throughout
    Writer ga;
    for (uint8_t b :
         { uint8_t{ 0x00 }, uint8_t{ 0x87 }, vault::kAlgP384, kAuthSlot, uint8_t{ 2 + kInner }, uint8_t{ 0x7C }, kInner,
           uint8_t{ 0x82 }, uint8_t{ 0x00 }, uint8_t{ 0x81 }, uint8_t{ kSha384Size } })
        ga.u8(b);
    ga.bytes(digest);
    ga.u8(0x00);
    uint8_t response[256];
    return inSession(card, true, [&]() -> Result<Bytes> {
        if (auto selected = select(card); !selected)
            return std::unexpected(selected.error());
        auto tries = emptyVerify(card);
        if (!tries)
            return std::unexpected(tries.error());
        if (*tries != triesShown)
            return fail(Errc::Policy, *tries);
        if (auto verified = verifyPin(card, pin); !verified)
            return std::unexpected(verified.error());
        auto answer = exchange(card, ga.data(), response);
        if (!answer)
            return std::unexpected(answer.error());
        if (answer->sw != kOk)
            return fail(Errc::CardStatus, answer->sw);
        const auto dynamic = findTlv(ByteView(response, answer->length), 0x7C);
        const auto signature = dynamic ? findTlv(*dynamic, 0x82) : std::nullopt;
        if (!signature || signature->empty() || signature->size() > 2 + 2 * (2 + 1 + kSha384Size))
            return fail(Errc::Malformed); // an ECDSA P-384 DER signature is at most 104 bytes
        return Bytes(signature->begin(), signature->end());
    });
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
    if (key.alg != vault::kAlgP384)
        return fail(Errc::Unsupported);
    if (!retiredSlot(key.slot))
        return fail(Errc::Policy);
    if (label.size() > vault::kMaxLabel)
        return fail(Errc::Malformed);
    std::array<uint8_t, crypto::kP384PointSize> ephemeral;
    auto shared = secureArena().allocate(crypto::kP384SecretSize);
    if (!shared)
        return std::unexpected(shared.error());
    if (!crypto::p384Ephemeral(key.point, ephemeral, shared->span().first<crypto::kP384SecretSize>()))
        return fail(Errc::Malformed);
    auto kek = kekFor(shared->span(), ephemeral, id, key.slot);
    if (!kek)
        return std::unexpected(kek.error());
    const Bytes prefix = vault::pivPrefix({ key.slot, key.alg, key.point, ephemeral, label });
    return vault::wrapMaster(vault::kTypePivP384, prefix, id, kek->span().first<crypto::kKeySize>(), master);
}

Result<SecureBuffer> unwrap(ApduTransport &card, ByteView pin, int triesShown, const vault::Recipient &r,
                            const vault::VaultId &id)
{
    const auto body = vault::parsePiv(r);
    if (!body)
        return fail(Errc::NotFound);
    if (pin.size() < 6 || pin.size() > kPinMax)
        return fail(Errc::Malformed);
    if (!crypto::p384Valid(body->ephemeralPoint.first<crypto::kP384PointSize>()))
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
    constexpr uint8_t kInner = 2 + 2 + crypto::kP384PointSize; // 101: short BER lengths throughout
    Writer ga;
    for (uint8_t b : { uint8_t{ 0x00 }, uint8_t{ 0x87 }, body->alg, body->slot, uint8_t{ 2 + kInner }, uint8_t{ 0x7C },
                       kInner, uint8_t{ 0x82 }, uint8_t{ 0x00 }, uint8_t{ 0x85 }, uint8_t{ crypto::kP384PointSize } })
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
        if (!secret || secret->size() != crypto::kP384SecretSize)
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
