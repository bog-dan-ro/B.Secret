// SPDX-License-Identifier: GPL-3.0-or-later
#include "TestUtil.hpp"
#include "crypto/Crypto.hpp"

#include <array>

using namespace bsecret;
using namespace bsecret::crypto;
using bsecret::test::hex;

TEST_CASE("HKDF-SHA256: RFC 5869 test cases 1 and 3 (empty salt)")
{
    const Bytes ikm(22, 0x0b);
    Bytes okm(42);
    hkdf(okm, ikm, hex("000102030405060708090a0b0c"), hex("f0f1f2f3f4f5f6f7f8f9"));
    CHECK(okm == hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"));
    hkdf(okm, ikm, {}, {});
    CHECK(okm == hex("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"));
}

TEST_CASE("XChaCha20-Poly1305 round trip; any change is refused and the output wiped")
{
    std::array<uint8_t, kKeySize> key;
    std::array<uint8_t, kNonceSize> nonce;
    randomBytes(key);
    randomBytes(nonce);
    const Bytes plain = hex("00112233445566778899aabbccddeeff00");
    const Bytes aad = hex("a0a1a2");
    const Bytes cipher = aeadEncrypt(plain, aad, nonce, key);
    REQUIRE(cipher.size() == plain.size() + kTagSize);
    Bytes out(plain.size());
    REQUIRE(aeadDecrypt(out, cipher, aad, nonce, key));
    CHECK(out == plain);

    for (size_t i = 0; i < cipher.size(); ++i) {
        Bytes bad = cipher;
        bad[i] ^= 0x01;
        CHECK_FALSE(aeadDecrypt(out, bad, aad, nonce, key));
        CHECK(out == Bytes(plain.size(), 0));
    }
    Bytes badAad = aad;
    badAad[0] ^= 0x80;
    CHECK_FALSE(aeadDecrypt(out, cipher, badAad, nonce, key));
    std::array<uint8_t, kNonceSize> badNonce = nonce;
    badNonce[23] ^= 1;
    CHECK_FALSE(aeadDecrypt(out, cipher, aad, badNonce, key));
    Bytes wrongSize(plain.size() + 1);
    CHECK_FALSE(aeadDecrypt(wrongSize, cipher, aad, nonce, key));
}

TEST_CASE("HMAC-SHA256: RFC 4231 test cases 2 and 6 (key longer than a block)")
{
    std::array<uint8_t, 32> out;
    crypto::hmacSha256(out, view("Jefe"), view("what do ya want for nothing?"));
    CHECK(Bytes(out.begin(), out.end()) == hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    const Bytes key(131, 0xaa);
    crypto::hmacSha256(out, key, view("Test Using Larger Than Block-Size Key - Hash Key First"));
    CHECK(Bytes(out.begin(), out.end()) == hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));
}

TEST_CASE("BLAKE2b-256 MAC depends on key and data")
{
    std::array<uint8_t, kKeySize> key{};
    std::array<uint8_t, kMacSize> a, b, c;
    const Bytes data = hex("0102030405");
    mac(a, data, key);
    mac(b, data, key);
    CHECK(equal(a, b));
    key[0] = 1;
    mac(c, data, key);
    CHECK_FALSE(equal(a, c));
    key[0] = 0;
    mac(c, hex("0102030406"), key);
    CHECK_FALSE(equal(a, c));
}

TEST_CASE("Constant-time equal")
{
    CHECK(equal(hex("0102"), hex("0102")));
    CHECK_FALSE(equal(hex("0102"), hex("0103")));
    CHECK_FALSE(equal(hex("0102"), hex("010200")));
    CHECK(equal({}, {}));
}

TEST_CASE("ISO/IEC 7816-4 padding to 64-byte blocks")
{
    for (size_t n : std::initializer_list<size_t>{ 0, 1, 63, 64, 65 }) {
        Bytes buf(paddedSize(n, 64), 0xEE);
        CHECK(buf.size() % 64 == 0);
        CHECK(buf.size() > n);
        REQUIRE(pad(buf, n, 64));
        const auto back = unpad(buf, 64);
        REQUIRE(back);
        CHECK(*back == n);
    }
    CHECK_FALSE(unpad(Bytes(64, 0), 64));
    CHECK_FALSE(unpad(Bytes(63, 0x80), 64));
    Bytes small(63);
    CHECK_FALSE(pad(small, 0, 64));
}

TEST_CASE("Argon2id: deterministic per salt, refuses zero passes")
{
    std::array<uint8_t, kSaltSize> salt{};
    Bytes a(32), b(32), c(32);
    const Bytes pass = hex("70617373");
    REQUIRE(argon2id(a, pass, salt, 1, 8));
    REQUIRE(argon2id(b, pass, salt, 1, 8));
    CHECK(a == b);
    salt[0] = 1;
    REQUIRE(argon2id(c, pass, salt, 1, 8));
    CHECK(a != c);
    CHECK_FALSE(argon2id(c, pass, salt, 0, 8));
}

namespace {
// The P-256 generator.
// The P-384 generator (FIPS 186-4 D.1.2.4).
const Bytes kG =
        hex("04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
            "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f");
std::span<const uint8_t, kP384PointSize> point(const Bytes &b)
{
    return std::span<const uint8_t>(b).first<kP384PointSize>();
}
} // namespace

TEST_CASE("P-384 point validation")
{
    CHECK(p384Valid(point(kG)));
    Bytes off = kG;
    off[96] ^= 1;
    CHECK_FALSE(p384Valid(point(off)));
    Bytes compressedTag = kG;
    compressedTag[0] = 0x02;
    CHECK_FALSE(p384Valid(point(compressedTag)));
    CHECK_FALSE(p384Valid(point(Bytes(97, 0))));
}

TEST_CASE("P-384 ephemeral ECDH: with the generator as peer, the secret is the ephemeral x")
{
    // ECDH(e, G) = x(e*G) = x(ephemeral public point): checks the derivation without a private key.
    std::array<uint8_t, kP384PointSize> eph1, eph2;
    std::array<uint8_t, kP384SecretSize> s1, s2;
    REQUIRE(p384Ephemeral(point(kG), eph1, s1));
    REQUIRE(p384Ephemeral(point(kG), eph2, s2));
    CHECK(eph1[0] == 0x04);
    CHECK(std::equal(s1.begin(), s1.end(), eph1.begin() + 1));
    CHECK(std::equal(s2.begin(), s2.end(), eph2.begin() + 1));
    CHECK(eph1 != eph2);
    CHECK(p384Valid(eph1));

    Bytes off = kG;
    off[96] ^= 1;
    CHECK_FALSE(p384Ephemeral(point(off), eph1, s1));
}

TEST_CASE("One block of 3DES (SP 800-67 example) and AES (FIPS-197 C.1-C.3); wrong sizes refused")
{
    std::array<uint8_t, 8> d8;
    std::array<uint8_t, 16> d16;
    const Bytes tdesKey = hex("0123456789abcdef23456789abcdef01456789abcdef0123");
    REQUIRE(crypto::blockCipher(crypto::BlockCipher::TripleDes, true, tdesKey, view("The qufc"), d8));
    CHECK(Bytes(d8.begin(), d8.end()) == hex("a826fd8ce53b855f"));
    std::array<uint8_t, 8> back;
    REQUIRE(crypto::blockCipher(crypto::BlockCipher::TripleDes, false, tdesKey, d8, back));
    CHECK(text(back) == "The qufc");
    // PivApplet's factory management key (K1 = K2 = K3): accepted, and single DES in effect.
    const Bytes factory = hex("010203040506070801020304050607080102030405060708");
    REQUIRE(crypto::blockCipher(crypto::BlockCipher::TripleDes, true, factory, Bytes(8, 0), d8));
    CHECK(Bytes(d8.begin(), d8.end()) == hex("b073dc3fb209536d"));

    const Bytes plain = hex("00112233445566778899aabbccddeeff");
    const Bytes key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    struct Case
    {
        size_t keySize;
        const char *cipher;
    };
    for (const Case c :
         { Case{ 16, "69c4e0d86a7b0430d8cdb78070b4c55a" }, Case{ 24, "dda97ca4864cdfe06eaf70a0ec0d7191" },
           Case{ 32, "8ea2b7ca516745bfeafc49904b496089" } }) {
        const ByteView k = ByteView(key).first(c.keySize);
        REQUIRE(crypto::blockCipher(crypto::BlockCipher::Aes, true, k, plain, d16));
        CHECK(Bytes(d16.begin(), d16.end()) == hex(c.cipher));
        std::array<uint8_t, 16> again;
        REQUIRE(crypto::blockCipher(crypto::BlockCipher::Aes, false, k, d16, again));
        CHECK(Bytes(again.begin(), again.end()) == plain);
    }
    CHECK(crypto::blockSize(crypto::BlockCipher::TripleDes) == 8);
    CHECK(crypto::blockSize(crypto::BlockCipher::Aes) == 16);
    CHECK_FALSE(crypto::blockCipher(crypto::BlockCipher::TripleDes, true, ByteView(key).first(16), Bytes(8, 0), d8));
    CHECK_FALSE(crypto::blockCipher(crypto::BlockCipher::TripleDes, true, factory, Bytes(16, 0), d16)); // one block
    CHECK_FALSE(crypto::blockCipher(crypto::BlockCipher::Aes, true, ByteView(key).first(20), plain, d16));
    CHECK_FALSE(crypto::blockCipher(crypto::BlockCipher::Aes, true, ByteView(key).first(16), Bytes(8, 0), d8));
}
