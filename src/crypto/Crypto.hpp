// SPDX-License-Identifier: GPL-3.0-or-later
// The only code that uses libsodium and libcrypto. Short-lived intermediates (an HKDF PRK, the
// library's own state) are on the stack and wiped; keys that outlive a call live in the
// SecureArena, which the caller provides through the output spans.
#pragma once

#include "base/Bytes.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace bsecret::crypto {

constexpr size_t kKeySize = 32;
constexpr size_t kNonceSize = 24;
constexpr size_t kTagSize = 16;
constexpr size_t kMacSize = 32;
constexpr size_t kSaltSize = 16;
constexpr size_t kP384PointSize = 97;
constexpr size_t kP384SecretSize = 48;

using Key = std::span<const uint8_t, kKeySize>;
using Nonce = std::span<const uint8_t, kNonceSize>;

// Before confinement: initialises libsodium, and libcrypto without its config file, so that no config
// parser runs and neither reads a file later (docs/hardening.md). False if either cannot be.
[[nodiscard]] bool init();

void randomBytes(std::span<uint8_t> out);

// XChaCha20-Poly1305 (IETF). The result is plain.size() + kTagSize bytes.
Bytes aeadEncrypt(ByteView plain, ByteView aad, Nonce nonce, Key key);
// out.size() must be cipher.size() - kTagSize. False (out wiped) if the tag does not verify.
[[nodiscard]] bool aeadDecrypt(std::span<uint8_t> out, ByteView cipher, ByteView aad, Nonce nonce, Key key);

// HKDF-SHA256 (RFC 5869); an empty salt means HashLen zero bytes. out.size() <= 255 * 32.
void hkdf(std::span<uint8_t> out, ByteView ikm, ByteView salt, ByteView info);

// Argon2id v1.3 (libsodium crypto_pwhash). False if libsodium refuses the parameters or memory.
[[nodiscard]] bool argon2id(std::span<uint8_t> out, ByteView passphrase, std::span<const uint8_t, kSaltSize> salt,
                            uint32_t ops, uint32_t memKiB);

// HMAC-SHA256 (RFC 2104) with a key of any length.
void hmacSha256(std::span<uint8_t, 32> out, ByteView key, ByteView data);

// BLAKE2b-256 keyed with a 32-byte key.
void mac(std::span<uint8_t, kMacSize> out, ByteView data, Key key);

// Constant time for equal sizes; different sizes compare unequal.
[[nodiscard]] bool equal(ByteView a, ByteView b);

// ISO/IEC 7816-4 padding (libsodium sodium_pad): always adds 1..block bytes.
constexpr size_t paddedSize(size_t n, size_t block)
{
    return n + block - n % block;
}
// buf holds n data bytes and is paddedSize(n, block) long; pads it in place.
[[nodiscard]] bool pad(std::span<uint8_t> buf, size_t n, size_t block);
// The data length of a padded buffer, or nothing if the padding is invalid.
std::optional<size_t> unpad(ByteView buf, size_t block);

// Hashes and signature checks for the SSH agent (Verify.cpp).
constexpr size_t kSha1Size = 20;
constexpr size_t kSha256Size = 32;
constexpr size_t kSha384Size = 48;
void sha256(std::span<uint8_t, kSha256Size> out, ByteView data);
void sha384(std::span<uint8_t, kSha384Size> out, ByteView data);
// For hashed known_hosts names (|1|salt|hash) only.
void hmacSha1(std::span<uint8_t, kSha1Size> out, ByteView key, ByteView data);
[[nodiscard]] bool ed25519Verify(std::span<const uint8_t, 32> publicKey, ByteView message,
                                 std::span<const uint8_t, 64> signature);
// ECDSA with the curve's SHA-2 (P-256: SHA-256, P-384: SHA-384, P-521: SHA-512) over message; point
// uncompressed (04 || x || y), r and s big-endian unsigned. A server's host key, not one of ours: P-256 is
// accepted here.
enum class Curve { P256, P384, P521 };
[[nodiscard]] bool ecdsaVerify(Curve curve, ByteView point, ByteView message, ByteView r, ByteView s);
// RSASSA-PKCS1-v1_5 with SHA-256 (or SHA-512); n (>= 2048 bits) and e big-endian unsigned.
[[nodiscard]] bool rsaVerify(ByteView n, ByteView e, bool sha512, ByteView message, ByteView signature);

// One block in ECB, no padding (Block.cpp): the PIV management key's challenge-response. 3DES-EDE3 takes a 24-byte
// key and 8-byte blocks, AES a 16-, 24- or 32-byte key and 16-byte blocks. False for any other size.
enum class BlockCipher { TripleDes, Aes };
size_t blockSize(BlockCipher cipher);
[[nodiscard]] bool blockCipher(BlockCipher cipher, bool encrypt, ByteView key, ByteView in, std::span<uint8_t> out);

// An uncompressed P-384 point (04 || x || y) that is on the curve and not the identity.
[[nodiscard]] bool p384Valid(std::span<const uint8_t, kP384PointSize> point);
// ECDH with a fresh P-384 key pair whose private half is gone when this returns: writes its public
// point and the x coordinate of the shared point. False if peer is not a valid point.
[[nodiscard]] bool p384Ephemeral(std::span<const uint8_t, kP384PointSize> peer,
                                 std::span<uint8_t, kP384PointSize> ephemeralPublic,
                                 std::span<uint8_t, kP384SecretSize> shared);

} // namespace bsecret::crypto
