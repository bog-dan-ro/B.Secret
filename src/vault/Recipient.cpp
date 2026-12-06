// SPDX-License-Identifier: GPL-3.0-or-later
#include "Recipient.hpp"

namespace bsecret::vault {

namespace {

Bytes wrapAad(uint16_t type, ByteView prefix, const VaultId &id)
{
    Writer w;
    w.bytes(id);
    w.u16(type);
    w.bytes(prefix);
    return w.take();
}

size_t pointSize(uint8_t alg)
{
    return alg == kAlgP256 ? 65 : alg == kAlgP384 ? 97 : 0;
}

} // namespace

ByteView prefixOf(const Recipient &r)
{
    return ByteView(r.body).first(r.body.size() >= kWrapSize ? r.body.size() - kWrapSize : 0);
}

Recipient wrapMaster(uint16_t type, ByteView prefix, const VaultId &id, crypto::Key kek, crypto::Key master)
{
    std::array<uint8_t, crypto::kNonceSize> nonce;
    crypto::randomBytes(nonce);
    const Bytes sealed = crypto::aeadEncrypt(master, wrapAad(type, prefix, id), nonce, kek);
    Recipient r{ type, 0, Bytes(prefix.begin(), prefix.end()) };
    r.body.insert(r.body.end(), nonce.begin(), nonce.end());
    r.body.insert(r.body.end(), sealed.begin(), sealed.end());
    return r;
}

Result<SecureBuffer> unwrapMaster(const Recipient &r, const VaultId &id, crypto::Key kek)
{
    if (r.body.size() < kWrapSize)
        return fail(Errc::Malformed);
    const ByteView prefix = prefixOf(r);
    const ByteView wrap = ByteView(r.body).subspan(prefix.size());
    auto master = secureArena().allocate(kMasterSize);
    if (!master)
        return std::unexpected(master.error());
    if (!crypto::aeadDecrypt(master->span(), wrap.subspan(crypto::kNonceSize), wrapAad(r.type, prefix, id),
                             wrap.first<crypto::kNonceSize>(), kek))
        return fail(Errc::AuthFailed);
    return master;
}

std::optional<PivBody> parsePiv(const Recipient &r)
{
    if (r.type != kTypePivP256 && r.type != kTypePivP384)
        return std::nullopt;
    Reader in(prefixOf(r));
    PivBody b;
    b.slot = in.u8();
    b.alg = in.u8();
    const size_t points = pointSize(b.alg);
    b.cardPoint = in.bytes(points);
    b.ephemeralPoint = in.bytes(points);
    b.label = in.bytes(in.u8());
    const uint8_t wantAlg = r.type == kTypePivP256 ? kAlgP256 : kAlgP384;
    if (!in.atEnd() || b.alg != wantAlg || b.slot < kFirstRetiredSlot || b.slot > kLastRetiredSlot
        || b.cardPoint[0] != 0x04 || b.ephemeralPoint[0] != 0x04 || b.label.size() > kMaxLabel)
        return std::nullopt;
    return b;
}

Bytes pivPrefix(const PivBody &b)
{
    Writer w;
    w.u8(b.slot);
    w.u8(b.alg);
    w.bytes(b.cardPoint);
    w.bytes(b.ephemeralPoint);
    w.u8(static_cast<uint8_t>(b.label.size()));
    w.bytes(b.label);
    return w.take();
}

std::optional<PassphraseBody> parsePassphrase(const Recipient &r)
{
    if (r.type != kTypePassphrase)
        return std::nullopt;
    Reader in(prefixOf(r));
    PassphraseBody b;
    b.salt = in.bytes(crypto::kSaltSize);
    b.ops = in.u32();
    b.memKiB = in.u32();
    if (!in.atEnd() || b.ops < 1 || b.ops > kMaxArgonOps || b.memKiB < kMinArgonKiB || b.memKiB > kMaxArgonKiB)
        return std::nullopt;
    return b;
}

Bytes passphrasePrefix(const PassphraseBody &b)
{
    Writer w;
    w.bytes(b.salt);
    w.u32(b.ops);
    w.u32(b.memKiB);
    return w.take();
}

std::optional<TpmBody> parseTpm(const Recipient &r)
{
    if (r.type != kTypeTpm)
        return std::nullopt;
    Reader in(prefixOf(r));
    TpmBody b;
    b.publicArea = in.bytes(in.u16());
    b.privateArea = in.bytes(in.u16());
    const uint8_t pcrs = in.u8();
    if (!in.atEnd() || b.publicArea.empty() || b.privateArea.empty() || pcrs != 0)
        return std::nullopt;
    return b;
}

Bytes tpmPrefix(const TpmBody &b)
{
    Writer w;
    w.u16(static_cast<uint16_t>(b.publicArea.size()));
    w.bytes(b.publicArea);
    w.u16(static_cast<uint16_t>(b.privateArea.size()));
    w.bytes(b.privateArea);
    w.u8(0);
    return w.take();
}

std::optional<ByteView> parseRecoverySalt(const Recipient &r)
{
    const ByteView prefix = prefixOf(r);
    if (r.type != kTypeRecovery || prefix.size() != crypto::kSaltSize)
        return std::nullopt;
    return prefix;
}

Result<void> checkRecipient(const Recipient &r)
{
    if (r.body.size() < kWrapSize || (r.flags & ~kRecipientCritical) != 0)
        return fail(Errc::Malformed);
    switch (r.type) {
    case kTypePivP256:
    case kTypePivP384:
        return parsePiv(r) ? Result<void>{} : fail(Errc::Malformed);
    case kTypeTpm:
        return parseTpm(r) ? Result<void>{} : fail(Errc::Malformed);
    case kTypePassphrase:
        return parsePassphrase(r) ? Result<void>{} : fail(Errc::Malformed);
    case kTypeRecovery:
        return parseRecoverySalt(r) ? Result<void>{} : fail(Errc::Malformed);
    default:
        return (r.flags & kRecipientCritical) ? fail(Errc::Unsupported) : Result<void>{};
    }
}

} // namespace bsecret::vault
