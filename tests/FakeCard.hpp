// SPDX-License-Identifier: GPL-3.0-or-later
// A PIV card in memory, for the core's tests, shaped on PivApplet 0.9.0 (the test card): SELECT; GET METADATA of the
// PIN (80), the PUK (81), the management key (9B) and the slots (9A..9E, 82..8C; others 6A86); empty VERIFY of the PIN
// and the PUK; VERIFY; GENERAL AUTHENTICATE with real P-384 keys — signing a digest with 9A, ECDH with any other slot
// that holds a key (82 to begin with) — and the management key's mutual authentication on 9B; CHANGE REFERENCE DATA,
// RESET RETRY COUNTER; GENERATE ASYMMETRIC KEY PAIR (P-384, after 9B). PIN and PUK counters and the verified states
// as a card keeps them: a reset clears the latter. Counts what it was asked. Its own OpenSSL calls, not B.Secret's.
// The exact APDUs are pinned by PivTests against recorded sessions; this one answers what the code sends.
#pragma once

#include "custody/piv/ApduTransport.hpp"
#include "crypto/Crypto.hpp"

#include <doctest/doctest.h>

#include <algorithm>
#include <array>
#include <map>
#include <memory>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <optional>
#include <string>

namespace bsecret::test {

class FakeCard final : public piv::ApduTransport
{
public:
    static constexpr int kMaxTries = 5;
    static constexpr int kMaxPukTries = 3;
    using Point = std::array<uint8_t, crypto::kP384PointSize>;

    FakeCard()
    {
        m_keys[0x9A] = generate(authPoint);
        m_keys[0x82] = generate(kmPoint);
        m_points[0x9A] = authPoint;
        m_points[0x82] = kmPoint;
    }

    Point authPoint{}; // 9A
    Point kmPoint{}; // 82
    std::string pin = "123456";
    std::string puk = "12345678";
    int tries = kMaxTries;
    int pukTries = kMaxPukTries;
    bool verified = false;
    bool present = true;
    bool reader = true; // false: open() answers as with no reader at all
    bool authKey = true; // whether 9A holds a key
    std::map<uint8_t, uint8_t> others; // more slots holding a key: slot -> algorithm (GET METADATA only)
    // The management key: PivApplet's factory 3DES key, and no default flag in its metadata (0.9.0 has none).
    uint8_t keyAlg = 0x03;
    Bytes managementKey = { 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8 };
    std::optional<bool> keyDefault;
    bool yubiKey = false; // GET METADATA 80/81 tag 06 as a YubiKey (total, left); no VERIFY of the PUK
    int opens = 0, verifies = 0, signatures = 0, resets = 0, changes = 0, keyAuths = 0, generations = 0;
    // The reader as presence() sees it: its count of card events, whether it can tell at all, a failing check.
    uint32_t events = 0;
    bool canTell = true;
    bool presenceFails = false;
    int presenceChecks = 0, unwatches = 0;

    // The public point of a key the card generated (or holds) in slot.
    std::optional<Point> pointOf(uint8_t slot) const
    {
        const auto k = m_points.find(slot);
        return k == m_points.end() ? std::nullopt : std::optional(k->second);
    }

    Result<void> open() override
    {
        if (!reader)
            return fail(Errc::NotFound);
        if (!present)
            return fail(Errc::Transport, 0x8010000C); // SCARD_E_NO_SMARTCARD
        ++opens;
        return {};
    }
    void close(bool reset) override
    {
        if (reset) {
            verified = false;
            m_keyUnlocked = false;
            ++resets;
        }
    }
    Result<uint32_t> presence() override
    {
        ++presenceChecks;
        if (!canTell)
            return fail(Errc::Unsupported);
        if (presenceFails)
            return fail(Errc::Transport, 0x8010001D); // SCARD_E_NO_SERVICE
        if (!present)
            return fail(Errc::NotFound);
        return events;
    }
    void unwatch() override { ++unwatches; }
    Result<size_t> transmit(ByteView c, std::span<uint8_t> out) override
    {
        Bytes r = answer(c);
        std::ranges::copy(r, out.begin());
        return r.size();
    }

private:
    struct PkeyFree
    {
        void operator()(EVP_PKEY *p) const { EVP_PKEY_free(p); }
    };
    using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;
    struct CtxFree
    {
        void operator()(EVP_PKEY_CTX *p) const { EVP_PKEY_CTX_free(p); }
    };
    using Ctx = std::unique_ptr<EVP_PKEY_CTX, CtxFree>;

    static Pkey generate(Point &point)
    {
        char curve[] = "secp384r1"; // not EVP_EC_gen, a macro that casts the name's const away
        Pkey key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", curve));
        REQUIRE(key);
        size_t n = 0;
        REQUIRE(EVP_PKEY_get_octet_string_param(key.get(), OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size(), &n));
        REQUIRE(n == point.size());
        return key;
    }

    // head || tail, sized once (GCC 16 misreads an init-list vector grown by insert as out of bounds).
    static Bytes joined(std::initializer_list<uint8_t> head, ByteView tail)
    {
        Bytes out(head.size() + tail.size());
        std::ranges::copy(head, out.begin());
        std::ranges::copy(tail, out.begin() + static_cast<ptrdiff_t>(head.size()));
        return out;
    }
    static Bytes sw(uint16_t s, Bytes data = {})
    {
        data.push_back(static_cast<uint8_t>(s >> 8));
        data.push_back(static_cast<uint8_t>(s));
        return data;
    }
    static uint16_t counter(int left) { return static_cast<uint16_t>(0x63C0 | left); }
    static bool has(uint8_t slot)
    {
        return (slot >= 0x9A && slot <= 0x9E && slot != 0x9B) || (slot >= 0x82 && slot <= 0x8C);
    }
    static std::string unpadded(ByteView padded)
    {
        std::string v(padded.begin(), padded.end());
        v.erase(v.find_last_not_of('\xFF') + 1);
        return v;
    }
    // PivApplet's rule for a new PIN or PUK: 6 digits, then digits or FF.
    static bool digits(ByteView padded)
    {
        for (size_t i = 0; i < 8; ++i) {
            const bool digit = padded[i] >= '0' && padded[i] <= '9';
            if (!digit && (i < 6 || padded[i] != 0xFF))
                return false;
        }
        return true;
    }
    size_t block() const { return keyAlg == 0x03 ? 8 : 16; }
    Bytes cipher(bool encrypt, ByteView in) const
    {
        const char *name = keyAlg == 0x03    ? "DES-EDE3-ECB"
                : managementKey.size() == 16 ? "AES-128-ECB"
                : managementKey.size() == 24 ? "AES-192-ECB"
                                             : "AES-256-ECB";
        EVP_CIPHER *c = EVP_CIPHER_fetch(nullptr, name, nullptr);
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        Bytes out(in.size());
        int n = 0;
        REQUIRE(c);
        REQUIRE(EVP_CipherInit_ex2(ctx, c, managementKey.data(), nullptr, encrypt ? 1 : 0, nullptr) == 1);
        EVP_CIPHER_CTX_set_padding(ctx, 0);
        REQUIRE(EVP_CipherUpdate(ctx, out.data(), &n, in.data(), static_cast<int>(in.size())) == 1);
        EVP_CIPHER_CTX_free(ctx);
        EVP_CIPHER_free(c);
        return out;
    }

    Bytes metadata(uint8_t ref)
    {
        if (ref == 0x80 || ref == 0x81) {
            const bool forPin = ref == 0x80;
            const int total = forPin ? kMaxTries : kMaxPukTries;
            const int left = forPin ? tries : pukTries;
            const bool factory = forPin ? pin == "123456" : puk == "12345678";
            if (yubiKey)
                return sw(0x9000,
                          { 0x05, 0x01, uint8_t{ factory }, 0x06, 0x02, static_cast<uint8_t>(total),
                            static_cast<uint8_t>(left) });
            return sw(0x9000, { 0x05, 0x01, uint8_t{ factory }, 0x06, 0x01, static_cast<uint8_t>(total) });
        }
        if (ref == 0x9B) {
            Bytes m = { 0x01, 0x01, keyAlg, 0x02, 0x02, 0x01, 0x00, 0x03, 0x01, 0x00 };
            if (keyDefault)
                m.insert(m.end(), { 0x05, 0x01, uint8_t{ *keyDefault } });
            return sw(0x9000, m);
        }
        if (const auto other = others.find(ref); other != others.end())
            return sw(0x9000, { 0x01, 0x01, other->second });
        if (!has(ref))
            return sw(0x6A86);
        const auto point = m_points.find(ref);
        if (point == m_points.end() || (ref == 0x9A && !authKey))
            return sw(0x9000, { 0x02, 0x02, 0x01, 0x00, 0x03, 0x01, 0x00 }); // an empty slot, as PivApplet
        return sw(0x9000,
                  joined({ 0x01, 0x01, 0x14, 0x02, 0x02, 0x01, 0x00, 0x03, 0x01, 0x00, 0x04, 0x63, 0x86, 0x61 },
                         point->second));
    }

    // CHANGE REFERENCE DATA (80, 81) and RESET RETRY COUNTER (80, with the PUK).
    Bytes change(ByteView c)
    {
        ++changes;
        const bool unblock = c[1] == 0x2C;
        const bool forPuk = unblock || c[3] == 0x81;
        int &left = forPuk ? pukTries : tries;
        const std::string &value = forPuk ? puk : pin;
        if (left == 0)
            return sw(0x6983);
        if (unpadded(c.subspan(5, 8)) != value) {
            --left;
            return sw(counter(left));
        }
        if (!digits(c.subspan(13, 8)))
            return sw(0x6A80);
        left = forPuk ? kMaxPukTries : kMaxTries;
        const std::string next = unpadded(c.subspan(13, 8));
        if (unblock) {
            pin = next;
            tries = kMaxTries;
        } else {
            (forPuk ? puk : pin) = next;
        }
        return sw(0x9000);
    }

    // GENERAL AUTHENTICATE on 9B: the witness asked (7C 02 80 00), then the decrypted witness and our challenge.
    Bytes keyAuth(ByteView c)
    {
        if (c[2] != keyAlg)
            return sw(0x6A86);
        const size_t b = block();
        if (c.size() == 10 && c[5] == 0x7C && c[7] == 0x80 && c[8] == 0x00) {
            m_witness.assign(b, 0);
            REQUIRE(RAND_bytes(m_witness.data(), static_cast<int>(b)) == 1);
            const Bytes sealed = cipher(true, m_witness);
            return sw(0x9000, joined({ 0x7C, static_cast<uint8_t>(2 + b), 0x80, static_cast<uint8_t>(b) }, sealed));
        }
        ++keyAuths;
        if (c.size() != 5 + 2 + 2 * (2 + b) + 1 || c[5] != 0x7C || c[7] != 0x80 || c[8] != b || c[9 + b] != 0x81
            || c[10 + b] != b)
            return sw(0x6A80);
        const bool known = !m_witness.empty() && std::ranges::equal(c.subspan(9, b), m_witness);
        m_witness.clear();
        if (!known)
            return sw(0x6A80);
        m_keyUnlocked = true;
        const Bytes proof = cipher(true, c.subspan(11 + b, b));
        return sw(0x9000, joined({ 0x7C, static_cast<uint8_t>(2 + b), 0x82, static_cast<uint8_t>(b) }, proof));
    }

    Bytes answer(ByteView c)
    {
        static const Bytes select = { 0x00, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00,
                                      0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00 };
        if (std::ranges::equal(c, select))
            return sw(0x9000);
        if (c.size() == 4 && c[1] == 0xF7) // GET METADATA
            return metadata(c[3]);
        if (c.size() == 4 && c[1] == 0x20) { // empty VERIFY
            if (c[3] == 0x81)
                return yubiKey ? sw(0x6A88) : sw(counter(pukTries)); // PivApplet 0.9.0 answers it
            return sw(verified ? 0x9000 : counter(tries));
        }
        if (c.size() == 13 && c[1] == 0x20) {
            ++verifies;
            if (tries == 0)
                return sw(0x6983);
            if (unpadded(c.subspan(5)) != pin) {
                --tries;
                verified = false;
                return sw(counter(tries));
            }
            tries = kMaxTries;
            verified = true;
            return sw(0x9000);
        }
        if (c.size() == 21 && (c[1] == 0x24 || c[1] == 0x2C) && c[4] == 0x10 && (c[1] == 0x24 || c[3] == 0x80))
            return change(c);
        if (c.size() > 4 && c[1] == 0x87 && c[3] == 0x9B)
            return keyAuth(c);
        if (c.size() > 11 && c[1] == 0x87) { // GENERAL AUTHENTICATE with a slot's key
            if (!verified)
                return sw(0x6982);
            if (c[3] == 0x9A && c[9] == 0x81 && c[10] == crypto::kSha384Size)
                return sign(c.subspan(11, crypto::kSha384Size));
            if (c[3] != 0x9A && c[9] == 0x85 && c[10] == crypto::kP384PointSize && m_keys.contains(c[3]))
                return derive(m_keys.at(c[3]).get(), c.subspan(11, crypto::kP384PointSize));
            return sw(0x6A80);
        }
        if (c.size() == 11 && c[1] == 0x47) { // GENERATE ASYMMETRIC KEY PAIR: 00 47 00 slot 05 AC 03 80 01 alg 00
            if (!has(c[3]))
                return sw(0x6A86);
            if (!m_keyUnlocked)
                return sw(0x6982);
            if (c[5] != 0xAC || c[7] != 0x80 || c[9] != 0x14)
                return sw(0x6A80);
            ++generations;
            Point point;
            m_keys[c[3]] = generate(point);
            m_points[c[3]] = point;
            return sw(0x9000, joined({ 0x7F, 0x49, 0x63, 0x86, 0x61 }, point));
        }
        return sw(0x6D00);
    }

    Bytes sign(ByteView digest)
    {
        Ctx ctx(EVP_PKEY_CTX_new(m_keys.at(0x9A).get(), nullptr));
        uint8_t der[128];
        size_t n = sizeof der;
        REQUIRE(EVP_PKEY_sign_init(ctx.get()) > 0);
        REQUIRE(EVP_PKEY_sign(ctx.get(), der, &n, digest.data(), digest.size()) > 0);
        ++signatures;
        return sw(0x9000,
                  joined({ 0x7C, static_cast<uint8_t>(2 + n), 0x82, static_cast<uint8_t>(n) }, ByteView(der, n)));
    }

    Bytes derive(EVP_PKEY *own, ByteView point)
    {
        char group[] = "secp384r1";
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
            OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, const_cast<uint8_t *>(point.data()),
                                              point.size()),
            OSSL_PARAM_construct_end(),
        };
        EVP_PKEY *raw = nullptr;
        Ctx from(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
        REQUIRE(EVP_PKEY_fromdata_init(from.get()) > 0);
        REQUIRE(EVP_PKEY_fromdata(from.get(), &raw, EVP_PKEY_PUBLIC_KEY, params) > 0);
        Pkey peer(raw);
        Ctx ctx(EVP_PKEY_CTX_new(own, nullptr));
        uint8_t secret[crypto::kP384SecretSize];
        size_t n = sizeof secret;
        REQUIRE(EVP_PKEY_derive_init(ctx.get()) > 0);
        REQUIRE(EVP_PKEY_derive_set_peer(ctx.get(), peer.get()) > 0);
        REQUIRE(EVP_PKEY_derive(ctx.get(), secret, &n) > 0);
        return sw(0x9000, joined({ 0x7C, 0x32, 0x82, 0x30 }, ByteView(secret, n)));
    }

    std::map<uint8_t, Pkey> m_keys; // the slots holding a private key
    std::map<uint8_t, Point> m_points; // their public points
    Bytes m_witness; // the witness the last 9B request handed out
    bool m_keyUnlocked = false; // 9B authenticated in this session
};

} // namespace bsecret::test
