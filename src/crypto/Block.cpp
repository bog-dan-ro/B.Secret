// SPDX-License-Identifier: GPL-3.0-or-later
// One block of 3DES or AES: the PIV management key's challenge and response (handoff 10, D4). Both ciphers are in
// libcrypto's default provider, which the core loads without a config file (single DES would need the legacy one).
#include "Crypto.hpp"

#include <memory>
#include <openssl/evp.h>

namespace bsecret::crypto {

namespace {

struct CipherFree
{
    void operator()(EVP_CIPHER *c) const { EVP_CIPHER_free(c); }
};
struct CtxFree
{
    void operator()(EVP_CIPHER_CTX *c) const { EVP_CIPHER_CTX_free(c); } // clears the key schedule
};

const char *cipherName(BlockCipher cipher, size_t keySize)
{
    if (cipher == BlockCipher::TripleDes)
        return keySize == 24 ? "DES-EDE3-ECB" : nullptr;
    switch (keySize) {
    case 16:
        return "AES-128-ECB";
    case 24:
        return "AES-192-ECB";
    case 32:
        return "AES-256-ECB";
    }
    return nullptr;
}

} // namespace

size_t blockSize(BlockCipher cipher)
{
    return cipher == BlockCipher::TripleDes ? 8 : 16;
}

bool blockCipher(BlockCipher cipher, bool encrypt, ByteView key, ByteView in, std::span<uint8_t> out)
{
    const char *name = cipherName(cipher, key.size());
    if (!name || in.size() != blockSize(cipher) || out.size() != in.size())
        return false;
    std::unique_ptr<EVP_CIPHER, CipherFree> c(EVP_CIPHER_fetch(nullptr, name, nullptr));
    std::unique_ptr<EVP_CIPHER_CTX, CtxFree> ctx(EVP_CIPHER_CTX_new());
    int n = 0;
    return c && ctx && EVP_CipherInit_ex2(ctx.get(), c.get(), key.data(), nullptr, encrypt ? 1 : 0, nullptr) == 1
            && EVP_CIPHER_CTX_set_padding(ctx.get(), 0) == 1
            && EVP_CipherUpdate(ctx.get(), out.data(), &n, in.data(), static_cast<int>(in.size())) == 1
            && static_cast<size_t>(n) == out.size();
}

} // namespace bsecret::crypto
