// SPDX-License-Identifier: GPL-3.0-or-later
// A PIV card in memory, for the core's SSH tests: SELECT, GET METADATA, empty VERIFY, VERIFY and GENERAL
// AUTHENTICATE with real P-384 keys — signing a digest with 9A, ECDH with 82 (a vault recipient) — and the
// PIN counter and verified state as a card keeps them: a reset clears the latter. Counts what it was asked.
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
#include <string>

namespace bsecret::test {

class FakeCard final : public piv::ApduTransport
{
public:
    static constexpr int kMaxTries = 5;
    using Point = std::array<uint8_t, crypto::kP384PointSize>;

    FakeCard() : m_auth(generate(authPoint)), m_km(generate(kmPoint)) { }

    Point authPoint{}; // 9A
    Point kmPoint{}; // 82
    std::string pin = "123456";
    int tries = kMaxTries;
    bool verified = false;
    bool present = true;
    bool authKey = true; // whether 9A holds a key
    std::map<uint8_t, uint8_t> others; // more retired slots holding a key: slot -> algorithm (GET METADATA only)
    int opens = 0, verifies = 0, signatures = 0, resets = 0;
    // The reader as presence() sees it: its count of card events, whether it can tell at all, a failing check.
    uint32_t events = 0;
    bool canTell = true;
    bool presenceFails = false;
    int presenceChecks = 0, unwatches = 0;

    Result<void> open() override
    {
        if (!present)
            return fail(Errc::Transport, 0x8010000C); // SCARD_E_NO_SMARTCARD
        ++opens;
        return {};
    }
    void close(bool reset) override
    {
        if (reset) {
            verified = false;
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
    uint16_t counter() const { return tries == 0 ? 0x6983 : static_cast<uint16_t>(0x63C0 | tries); }

    Bytes answer(ByteView c)
    {
        static const Bytes select = { 0x00, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00,
                                      0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00 };
        if (std::ranges::equal(c, select))
            return sw(0x9000);
        if (c.size() == 4 && c[1] == 0xF7) { // GET METADATA
            if (const auto other = others.find(c[3]); other != others.end())
                return sw(0x9000, { 0x01, 0x01, other->second });
            if ((c[3] != 0x9A || !authKey) && c[3] != 0x82)
                return sw(0x6A88);
            const Point &p = c[3] == 0x9A ? authPoint : kmPoint;
            return sw(0x9000, joined({ 0x01, 0x01, 0x14, 0x04, 0x63, 0x86, 0x61 }, p));
        }
        if (c.size() == 4 && c[1] == 0x20) // empty VERIFY
            return sw(verified ? 0x9000 : counter());
        if (c.size() == 13 && c[1] == 0x20) {
            ++verifies;
            if (tries == 0)
                return sw(0x6983);
            Bytes padded(pin.begin(), pin.end());
            padded.resize(8, 0xFF);
            if (!std::ranges::equal(c.subspan(5), padded)) {
                --tries;
                verified = false;
                return sw(counter());
            }
            tries = kMaxTries;
            verified = true;
            return sw(0x9000);
        }
        if (c.size() > 11 && c[1] == 0x87) { // GENERAL AUTHENTICATE
            if (!verified)
                return sw(0x6982);
            if (c[3] == 0x9A && c[9] == 0x81 && c[10] == crypto::kSha384Size)
                return sign(c.subspan(11, crypto::kSha384Size));
            if (c[3] == 0x82 && c[9] == 0x85 && c[10] == crypto::kP384PointSize)
                return derive(c.subspan(11, crypto::kP384PointSize));
            return sw(0x6A80);
        }
        return sw(0x6D00);
    }

    Bytes sign(ByteView digest)
    {
        Ctx ctx(EVP_PKEY_CTX_new(m_auth.get(), nullptr));
        uint8_t der[128];
        size_t n = sizeof der;
        REQUIRE(EVP_PKEY_sign_init(ctx.get()) > 0);
        REQUIRE(EVP_PKEY_sign(ctx.get(), der, &n, digest.data(), digest.size()) > 0);
        ++signatures;
        return sw(0x9000,
                  joined({ 0x7C, static_cast<uint8_t>(2 + n), 0x82, static_cast<uint8_t>(n) }, ByteView(der, n)));
    }

    Bytes derive(ByteView point)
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
        Ctx ctx(EVP_PKEY_CTX_new(m_km.get(), nullptr));
        uint8_t secret[crypto::kP384SecretSize];
        size_t n = sizeof secret;
        REQUIRE(EVP_PKEY_derive_init(ctx.get()) > 0);
        REQUIRE(EVP_PKEY_derive_set_peer(ctx.get(), peer.get()) > 0);
        REQUIRE(EVP_PKEY_derive(ctx.get(), secret, &n) > 0);
        return sw(0x9000, joined({ 0x7C, 0x32, 0x82, 0x30 }, ByteView(secret, n)));
    }

    Pkey m_auth, m_km;
};

} // namespace bsecret::test
