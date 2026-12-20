// SPDX-License-Identifier: GPL-3.0-or-later
// Hashes and signature checks for B.Secret's SSH agent (handoff 05, B): the server's session-bind
// signature over the session id, under the host key ssh reports; SHA-384 of what the card signs;
// HMAC-SHA1 of hashed known_hosts names. Verification only: no key is made or kept here.
#include "Crypto.hpp"

#include <memory>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/param_build.h>
#include <sodium.h>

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
struct MdCtxFree
{
    void operator()(EVP_MD_CTX *p) const { EVP_MD_CTX_free(p); }
};
struct BnFree
{
    void operator()(BIGNUM *p) const { BN_free(p); }
};
struct SigFree
{
    void operator()(ECDSA_SIG *p) const { ECDSA_SIG_free(p); }
};
struct BldFree
{
    void operator()(OSSL_PARAM_BLD *p) const { OSSL_PARAM_BLD_free(p); }
};
struct ParamFree
{
    void operator()(OSSL_PARAM *p) const { OSSL_PARAM_free(p); }
};
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;
using Ctx = std::unique_ptr<EVP_PKEY_CTX, CtxFree>;
using MdCtx = std::unique_ptr<EVP_MD_CTX, MdCtxFree>;
using Bn = std::unique_ptr<BIGNUM, BnFree>;

void digest(const EVP_MD *md, ByteView data, std::span<uint8_t> out)
{
    unsigned n = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &n, md, nullptr);
}

Pkey fromData(const char *type, const OSSL_PARAM *params)
{
    EVP_PKEY *raw = nullptr;
    Ctx ctx(EVP_PKEY_CTX_new_from_name(nullptr, type, nullptr));
    if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) <= 0
        || EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_PUBLIC_KEY, const_cast<OSSL_PARAM *>(params)) <= 0)
        return {};
    return Pkey(raw);
}

bool verifyWith(EVP_PKEY *key, const EVP_MD *md, ByteView message, ByteView signature)
{
    MdCtx ctx(EVP_MD_CTX_new());
    return ctx && EVP_DigestVerifyInit(ctx.get(), nullptr, md, nullptr, key) > 0
            && EVP_DigestVerify(ctx.get(), signature.data(), signature.size(), message.data(), message.size()) == 1;
}

} // namespace

void sha256(std::span<uint8_t, kSha256Size> out, ByteView data)
{
    digest(EVP_sha256(), data, out);
}

void sha384(std::span<uint8_t, kSha384Size> out, ByteView data)
{
    digest(EVP_sha384(), data, out);
}

void hmacSha1(std::span<uint8_t, kSha1Size> out, ByteView key, ByteView data)
{
    unsigned n = 0;
    HMAC(EVP_sha1(), key.data(), static_cast<int>(key.size()), data.data(), data.size(), out.data(), &n);
}

bool ed25519Verify(std::span<const uint8_t, 32> publicKey, ByteView message, std::span<const uint8_t, 64> signature)
{
    return crypto_sign_verify_detached(signature.data(), message.data(), message.size(), publicKey.data()) == 0;
}

bool ecdsaVerify(Curve curve, ByteView point, ByteView message, ByteView r, ByteView s)
{
    const char *group = curve == Curve::P256 ? "prime256v1" : curve == Curve::P384 ? "secp384r1" : "secp521r1";
    const EVP_MD *md = curve == Curve::P256 ? EVP_sha256() : curve == Curve::P384 ? EVP_sha384() : EVP_sha512();
    if (point.empty() || point[0] != 0x04 || r.empty() || s.empty())
        return false;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, const_cast<char *>(group), 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, const_cast<uint8_t *>(point.data()), point.size()),
        OSSL_PARAM_construct_end(),
    };
    Pkey key = fromData("EC", params);
    if (!key)
        return false; // not on the curve, or not a point at all
    std::unique_ptr<ECDSA_SIG, SigFree> sig(ECDSA_SIG_new());
    BIGNUM *br = BN_bin2bn(r.data(), static_cast<int>(r.size()), nullptr);
    BIGNUM *bs = BN_bin2bn(s.data(), static_cast<int>(s.size()), nullptr);
    if (!sig || !br || !bs || ECDSA_SIG_set0(sig.get(), br, bs) != 1) {
        BN_free(br);
        BN_free(bs);
        return false;
    }
    unsigned char *der = nullptr;
    const int length = i2d_ECDSA_SIG(sig.get(), &der);
    if (length <= 0)
        return false;
    const bool ok = verifyWith(key.get(), md, message, ByteView(der, static_cast<size_t>(length)));
    OPENSSL_free(der);
    return ok;
}

bool rsaVerify(ByteView n, ByteView e, bool sha512, ByteView message, ByteView signature)
{
    if (n.size() < 2048 / 8 || n.size() > 16384 / 8 || e.empty() || e.size() > 8)
        return false; // at least 2048 bits
    Bn bn(BN_bin2bn(n.data(), static_cast<int>(n.size()), nullptr));
    Bn be(BN_bin2bn(e.data(), static_cast<int>(e.size()), nullptr));
    std::unique_ptr<OSSL_PARAM_BLD, BldFree> bld(OSSL_PARAM_BLD_new());
    if (!bn || !be || !bld || BN_num_bits(bn.get()) < 2048
        || !OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_N, bn.get())
        || !OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_E, be.get()))
        return false;
    std::unique_ptr<OSSL_PARAM, ParamFree> params(OSSL_PARAM_BLD_to_param(bld.get()));
    if (!params)
        return false;
    Pkey key = fromData("RSA", params.get());
    return key && verifyWith(key.get(), sha512 ? EVP_sha512() : EVP_sha256(), message, signature);
}

} // namespace bsecret::crypto
