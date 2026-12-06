// SPDX-License-Identifier: GPL-3.0-or-later
// libsodium has no P-256; the PIV card's key-management slots are P-256, so wrapping the master
// key to a card needs it on the host. Unwrapping does not: the card does that ECDH.
#include "Crypto.hpp"

#include <memory>
#include <openssl/core_names.h>
#include <openssl/evp.h>

namespace bsecret::crypto {

namespace {

struct PkeyFree
{
    void operator()(EVP_PKEY *p) const { EVP_PKEY_free(p); }
};
struct CtxFree
{
    void operator()(EVP_PKEY_CTX *p) const { EVP_PKEY_CTX_free(p); }
};
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;
using Ctx = std::unique_ptr<EVP_PKEY_CTX, CtxFree>;

// Imports a public point; nullptr unless it is on the curve and not the identity.
Pkey publicKey(std::span<const uint8_t, kP256PointSize> point)
{
    if (point[0] != 0x04)
        return {};
    char group[] = "prime256v1";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, const_cast<uint8_t *>(point.data()), point.size()),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY *raw = nullptr;
    Ctx ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) <= 0
        || EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_PUBLIC_KEY, params) <= 0)
        return {};
    Pkey key(raw);
    Ctx check(EVP_PKEY_CTX_new(key.get(), nullptr));
    if (!check || EVP_PKEY_public_check(check.get()) != 1)
        return {};
    return key;
}

} // namespace

bool p256Valid(std::span<const uint8_t, kP256PointSize> point)
{
    return publicKey(point) != nullptr;
}

bool p256Ephemeral(std::span<const uint8_t, kP256PointSize> peer, std::span<uint8_t, kP256PointSize> ephemeralPublic,
                   std::span<uint8_t, kP256SecretSize> shared)
{
    Pkey peerKey = publicKey(peer);
    if (!peerKey)
        return false;
    // Freed (and its scalar cleared by OpenSSL) when this returns.
    Pkey ephemeral(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
    size_t publicLen = 0;
    if (!ephemeral
        || EVP_PKEY_get_octet_string_param(ephemeral.get(), OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, ephemeralPublic.data(),
                                           ephemeralPublic.size(), &publicLen)
                != 1
        || publicLen != kP256PointSize)
        return false;
    Ctx derive(EVP_PKEY_CTX_new(ephemeral.get(), nullptr));
    size_t sharedLen = shared.size();
    return derive && EVP_PKEY_derive_init(derive.get()) == 1
            && EVP_PKEY_derive_set_peer(derive.get(), peerKey.get()) == 1
            && EVP_PKEY_derive(derive.get(), shared.data(), &sharedLen) == 1 && sharedLen == kP256SecretSize;
}

} // namespace bsecret::crypto
