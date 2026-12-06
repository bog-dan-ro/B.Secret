// SPDX-License-Identifier: GPL-3.0-or-later
#include "Recovery.hpp"

namespace bsecret::custody {

namespace {

constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
constexpr size_t kSymbols = (kRecoveryKeySize * 8 + 4) / 5; // 26

Result<SecureBuffer> recoveryKek(ByteView key, ByteView salt, const vault::VaultId &id)
{
    if (key.size() != kRecoveryKeySize)
        return fail(Errc::Malformed);
    auto kek = secureArena().allocate(crypto::kKeySize);
    if (!kek)
        return kek;
    Writer info;
    info.bytes(view("B.Secret v1 recovery"));
    info.bytes(id);
    crypto::hkdf(kek->span(), key, salt, info.data());
    return kek;
}

} // namespace

Result<SecureBuffer> newRecoveryKey()
{
    auto key = secureArena().allocate(kRecoveryKeySize);
    if (key)
        crypto::randomBytes(key->span());
    return key;
}

Result<vault::Recipient> recoveryRecipient(ByteView key, const vault::VaultId &id, crypto::Key master)
{
    std::array<uint8_t, crypto::kSaltSize> salt;
    crypto::randomBytes(salt);
    auto kek = recoveryKek(key, salt, id);
    if (!kek)
        return std::unexpected(kek.error());
    return vault::wrapMaster(vault::kTypeRecovery, salt, id, kek->span().first<crypto::kKeySize>(), master);
}

Result<SecureBuffer> recoveryUnwrap(ByteView key, const vault::Recipient &r, const vault::VaultId &id)
{
    const auto salt = vault::parseRecoverySalt(r);
    if (!salt)
        return fail(Errc::NotFound);
    auto kek = recoveryKek(key, *salt, id);
    if (!kek)
        return kek;
    return vault::unwrapMaster(r, id, kek->span().first<crypto::kKeySize>());
}

Result<SecureBuffer> formatRecoveryKey(ByteView key)
{
    if (key.size() != kRecoveryKeySize)
        return fail(Errc::Malformed);
    auto text = secureArena().allocate(kRecoveryTextSize);
    if (!text)
        return text;
    uint32_t acc = 0;
    size_t bits = 0, symbols = 0, at = 0;
    auto emit = [&](uint32_t symbol) {
        if (symbols > 0 && symbols % 4 == 0)
            text->data()[at++] = '-';
        text->data()[at++] = static_cast<uint8_t>(kAlphabet[symbol & 31]);
        ++symbols;
    };
    for (uint8_t byte : key) {
        acc = (acc << 8) | byte;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            emit(acc >> bits);
            acc &= (1u << bits) - 1;
        }
    }
    emit(acc << (5 - bits));
    acc = 0;
    return text;
}

Result<SecureBuffer> parseRecoveryKey(ByteView text)
{
    auto key = secureArena().allocate(kRecoveryKeySize);
    if (!key)
        return key;
    uint32_t acc = 0;
    size_t bits = 0, symbols = 0, at = 0;
    for (uint8_t c : text) {
        if (c == '-' || c == ' ')
            continue;
        if (c >= 'a' && c <= 'z')
            c = static_cast<uint8_t>(c - 'a' + 'A');
        uint32_t value;
        if (c >= 'A' && c <= 'Z')
            value = static_cast<uint32_t>(c - 'A');
        else if (c >= '2' && c <= '7')
            value = static_cast<uint32_t>(c - '2' + 26);
        else
            return fail(Errc::Malformed);
        if (++symbols > kSymbols)
            return fail(Errc::Malformed);
        acc = (acc << 5) | value;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (at < kRecoveryKeySize)
                key->data()[at++] = static_cast<uint8_t>(acc >> bits);
            acc &= (1u << bits) - 1;
        }
    }
    const bool ok = symbols == kSymbols && at == kRecoveryKeySize && acc == 0;
    acc = 0;
    if (!ok)
        return fail(Errc::Malformed);
    return key;
}

} // namespace bsecret::custody
