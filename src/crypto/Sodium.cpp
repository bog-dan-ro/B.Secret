// SPDX-License-Identifier: GPL-3.0-or-later
#include "Crypto.hpp"

#include <cstdio>
#include <cstdlib>
#include <openssl/crypto.h>
#include <sodium.h>

namespace bsecret::crypto {

namespace {

// libsodium must be initialised before use; without an entropy source it cannot be: fail closed.
void ready()
{
    static const bool ok = sodium_init() >= 0;
    if (!ok) {
        std::fputs("bsecret: libsodium cannot be initialised\n", stderr);
        std::abort();
    }
}

} // namespace

bool init()
{
    return sodium_init() >= 0 && OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, nullptr) == 1;
}

void randomBytes(std::span<uint8_t> out)
{
    ready();
    randombytes_buf(out.data(), out.size());
}

Bytes aeadEncrypt(ByteView plain, ByteView aad, Nonce nonce, Key key)
{
    ready();
    Bytes out(plain.size() + kTagSize);
    crypto_aead_xchacha20poly1305_ietf_encrypt(out.data(), nullptr, plain.data(), plain.size(), aad.data(), aad.size(),
                                               nullptr, nonce.data(), key.data());
    return out;
}

bool aeadDecrypt(std::span<uint8_t> out, ByteView cipher, ByteView aad, Nonce nonce, Key key)
{
    ready();
    if (cipher.size() < kTagSize || out.size() != cipher.size() - kTagSize)
        return false;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(out.data(), nullptr, nullptr, cipher.data(), cipher.size(),
                                                   aad.data(), aad.size(), nonce.data(), key.data())
        != 0) {
        sodium_memzero(out.data(), out.size());
        return false;
    }
    return true;
}

void hkdf(std::span<uint8_t> out, ByteView ikm, ByteView salt, ByteView info)
{
    ready();
    uint8_t prk[crypto_kdf_hkdf_sha256_KEYBYTES];
    crypto_kdf_hkdf_sha256_extract(prk, salt.data(), salt.size(), ikm.data(), ikm.size());
    const int rc = crypto_kdf_hkdf_sha256_expand(out.data(), out.size(), reinterpret_cast<const char *>(info.data()),
                                                 info.size(), prk);
    sodium_memzero(prk, sizeof prk);
    if (rc != 0) // only for out.size() > 255 * 32: a caller bug
        std::abort();
}

bool argon2id(std::span<uint8_t> out, ByteView passphrase, std::span<const uint8_t, kSaltSize> salt, uint32_t ops,
              uint32_t memKiB)
{
    ready();
    return crypto_pwhash(out.data(), out.size(), reinterpret_cast<const char *>(passphrase.data()), passphrase.size(),
                         salt.data(), ops, size_t{ memKiB } * 1024, crypto_pwhash_ALG_ARGON2ID13)
            == 0;
}

void hmacSha256(std::span<uint8_t, 32> out, ByteView key, ByteView data)
{
    ready();
    crypto_auth_hmacsha256_state state;
    crypto_auth_hmacsha256_init(&state, key.data(), key.size());
    crypto_auth_hmacsha256_update(&state, data.data(), data.size());
    crypto_auth_hmacsha256_final(&state, out.data());
    sodium_memzero(&state, sizeof state);
}

void mac(std::span<uint8_t, kMacSize> out, ByteView data, Key key)
{
    ready();
    crypto_generichash(out.data(), out.size(), data.data(), data.size(), key.data(), key.size());
}

bool equal(ByteView a, ByteView b)
{
    ready();
    return a.size() == b.size() && (a.empty() || sodium_memcmp(a.data(), b.data(), a.size()) == 0);
}

bool pad(std::span<uint8_t> buf, size_t n, size_t block)
{
    ready();
    size_t padded = 0;
    return buf.size() == paddedSize(n, block) && sodium_pad(&padded, buf.data(), n, block, buf.size()) == 0
            && padded == buf.size();
}

std::optional<size_t> unpad(ByteView buf, size_t block)
{
    ready();
    size_t n = 0;
    if (buf.empty() || buf.size() % block != 0 || sodium_unpad(&n, buf.data(), buf.size(), block) != 0)
        return std::nullopt;
    return n;
}

} // namespace bsecret::crypto
