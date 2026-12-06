// SPDX-License-Identifier: GPL-3.0-or-later
#include "Passphrase.hpp"

#include <cerrno>

namespace bsecret::custody {

namespace {

Result<SecureBuffer> passphraseKek(ByteView passphrase, const vault::PassphraseBody &body, const vault::VaultId &id)
{
    auto stretched = secureArena().allocate(crypto::kKeySize);
    auto kek = secureArena().allocate(crypto::kKeySize);
    if (!stretched || !kek)
        return fail(Errc::ArenaFull);
    if (!crypto::argon2id(stretched->span(), passphrase, body.salt.first<crypto::kSaltSize>(), body.ops, body.memKiB))
        return fail(Errc::System, ENOMEM);
    Writer info;
    info.bytes(view("B.Secret v1 passphrase"));
    info.bytes(id);
    crypto::hkdf(kek->span(), stretched->span(), {}, info.data());
    return kek;
}

} // namespace

Result<vault::Recipient> passphraseRecipient(ByteView passphrase, Argon2Params params, const vault::VaultId &id,
                                             crypto::Key master)
{
    std::array<uint8_t, crypto::kSaltSize> salt;
    crypto::randomBytes(salt);
    if (params.ops < 1 || params.ops > vault::kMaxArgonOps || params.memKiB < vault::kMinArgonKiB
        || params.memKiB > vault::kMaxArgonKiB)
        return fail(Errc::Malformed); // parameters a reader would refuse
    const vault::PassphraseBody body{ salt, params.ops, params.memKiB };
    const Bytes prefix = vault::passphrasePrefix(body);
    auto kek = passphraseKek(passphrase, body, id);
    if (!kek)
        return std::unexpected(kek.error());
    return vault::wrapMaster(vault::kTypePassphrase, prefix, id, kek->span().first<crypto::kKeySize>(), master);
}

Result<SecureBuffer> passphraseUnwrap(ByteView passphrase, const vault::Recipient &r, const vault::VaultId &id)
{
    const auto body = vault::parsePassphrase(r);
    if (!body)
        return fail(Errc::NotFound);
    auto kek = passphraseKek(passphrase, *body, id);
    if (!kek)
        return kek;
    return vault::unwrapMaster(r, id, kek->span().first<crypto::kKeySize>());
}

} // namespace bsecret::custody
