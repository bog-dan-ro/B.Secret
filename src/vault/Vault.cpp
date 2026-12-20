// SPDX-License-Identifier: GPL-3.0-or-later
#include "Vault.hpp"

#include <algorithm>
#include <ctime>
#include <limits>
#include <map>
#include <string_view>

namespace bsecret::vault {

namespace {

constexpr uint8_t kMagic[8] = { 'B', 'S', 'E', 'C', 'R', 'E', 'T', 0 };
constexpr size_t kMinIndexBytes = crypto::kNonceSize + 4 + crypto::kTagSize;
constexpr size_t kRecordOverhead = crypto::kNonceSize + crypto::kTagSize;
constexpr size_t kMinRecord = kRecordOverhead + kPadBlock;
constexpr size_t kMaxRecord = kRecordOverhead + crypto::paddedSize(kMaxSecret, kPadBlock);

// HKDF(M, salt = vault_id, info = "B.Secret v1 " name || extra)
Result<SecureBuffer> deriveKey(crypto::Key master, const VaultId &id, std::string_view name, ByteView extra = {})
{
    auto key = secureArena().allocate(crypto::kKeySize);
    if (!key)
        return key;
    Writer info;
    info.bytes(view("B.Secret v1 "));
    info.bytes(view(name));
    info.bytes(extra);
    crypto::hkdf(key->span(), master, id, info.data());
    return key;
}

// An owner id as everything names it: u8 length || bytes.
Bytes ownerField(ByteView owner)
{
    Writer w;
    w.u8(static_cast<uint8_t>(owner.size()));
    w.bytes(owner);
    return w.take();
}

Result<SecureBuffer> ownerKey(crypto::Key master, const VaultId &id, ByteView owner)
{
    return deriveKey(master, id, "owner", ownerField(owner));
}

// AAD of a wrapped data key: vault_id || owner || secret_id; a record adds its record_version.
Bytes keyAad(const VaultId &id, ByteView owner, const SecretId &secret)
{
    Writer w;
    w.bytes(id);
    w.bytes(ownerField(owner));
    w.bytes(secret);
    return w.take();
}

Bytes recordAad(const VaultId &id, ByteView owner, const SecretId &secret, uint64_t recordVersion)
{
    Writer w;
    w.bytes(keyAad(id, owner, secret));
    w.u64(recordVersion);
    return w.take();
}

Bytes headerBytes(const Header &h)
{
    Writer w;
    w.bytes(kMagic);
    w.u16(h.version);
    w.u16(h.suite);
    w.u32(h.flags);
    w.bytes(h.id);
    w.u64(h.epoch);
    w.u16(h.recipients);
    w.u16(0);
    w.u32(h.recipientBytes);
    w.u64(h.indexBytes);
    w.u64(h.payloadBytes);
    return w.take();
}

// The metadata fits its length prefixes.
Result<void> checkEntry(const Entry &e)
{
    if (e.owner.empty())
        return fail(Errc::Malformed);
    if (e.owner.size() > 255 || e.collection.size() > 255 || e.label.size() > 0xffff || e.attributes.size() > 0xffff
        || e.contentType.size() > 255)
        return fail(Errc::TooLarge);
    for (const Attribute &a : e.attributes) {
        if (a.name.size() > 255 || a.value.size() > 0xffff)
            return fail(Errc::TooLarge);
    }
    return {};
}

template <size_t N>
void copyTo(std::array<uint8_t, N> &out, ByteView in)
{
    std::copy_n(in.begin(), std::min(N, in.size()), out.begin());
}

} // namespace

Vault newVault()
{
    Vault v;
    crypto::randomBytes(v.id);
    return v;
}

Result<Outer> readOuter(ByteView file)
{
    Reader in(file);
    Outer out;
    Header &h = out.header;
    const ByteView magic = in.bytes(sizeof kMagic);
    h.version = in.u16();
    h.suite = in.u16();
    h.flags = in.u32();
    copyTo(h.id, in.bytes(h.id.size()));
    h.epoch = in.u64();
    h.recipients = in.u16();
    const uint16_t reserved = in.u16();
    h.recipientBytes = in.u32();
    h.indexBytes = in.u64();
    h.payloadBytes = in.u64();
    if (!in.ok() || !std::ranges::equal(magic, ByteView(kMagic)))
        return fail(Errc::Malformed);
    if (h.version != kVersion || h.suite != kSuite || (h.flags & ~kFlagSso) != 0)
        return fail(Errc::Unsupported);
    if (reserved != 0 || h.recipients < 1 || h.recipients > kMaxRecipients || h.indexBytes < kMinIndexBytes)
        return fail(Errc::Malformed);
    if (h.recipientBytes > kMaxRecipientBytes || h.indexBytes > kMaxIndexBytes || h.payloadBytes > kMaxPayloadBytes)
        return fail(Errc::TooLarge);
    if (file.size() != kHeaderSize + h.recipientBytes + h.indexBytes + h.payloadBytes + crypto::kMacSize)
        return fail(Errc::Malformed);

    Reader table(in.bytes(h.recipientBytes));
    for (size_t i = 0; i < h.recipients; ++i) {
        Recipient r;
        r.type = table.u16();
        r.flags = table.u16();
        const ByteView body = table.bytes(table.u32());
        if (!table.ok())
            return fail(Errc::Malformed);
        r.body.assign(body.begin(), body.end());
        if (auto checked = checkRecipient(r); !checked)
            return std::unexpected(checked.error());
        out.recipients.push_back(std::move(r));
    }
    if (!table.atEnd())
        return fail(Errc::Malformed);
    return out;
}

Result<std::vector<Entry>> parseIndex(ByteView plain, ByteView payloads)
{
    Reader in(plain);
    std::vector<Entry> entries;
    const uint32_t count = in.u32();
    for (uint32_t i = 0; i < count && in.ok(); ++i) {
        Entry e;
        copyTo(e.id, in.bytes(e.id.size()));
        const ByteView owner = in.bytes(in.u8());
        e.owner.assign(owner.begin(), owner.end());
        e.collection = text(in.bytes(in.u8()));
        e.label = text(in.bytes(in.u16()));
        const uint16_t attributes = in.u16();
        for (uint16_t j = 0; j < attributes && in.ok(); ++j) {
            Attribute a;
            a.name = text(in.bytes(in.u8()));
            a.value = text(in.bytes(in.u16()));
            e.attributes.push_back(std::move(a));
        }
        e.contentType = text(in.bytes(in.u8()));
        e.created = in.u64();
        e.modified = in.u64();
        e.recordVersion = in.u64();
        e.policy = in.u32();
        copyTo(e.wrappedKey, in.bytes(e.wrappedKey.size()));
        const uint64_t offset = in.u64();
        const uint32_t length = in.u32();
        if (!in.ok() || offset > payloads.size() || length > payloads.size() - offset)
            return fail(Errc::Malformed);
        const ByteView record = payloads.subspan(static_cast<size_t>(offset), length);
        e.record.assign(record.begin(), record.end());
        if (!checkEntry(e) || length < kMinRecord || length > kMaxRecord || (length - kRecordOverhead) % kPadBlock != 0)
            return fail(Errc::Malformed);
        entries.push_back(std::move(e));
    }
    if (!in.atEnd())
        return fail(Errc::Malformed);
    return entries;
}

Result<Vault> openVault(ByteView file, crypto::Key master)
{
    auto outer = readOuter(file);
    if (!outer)
        return std::unexpected(outer.error());
    const Header &h = outer->header;

    auto fileKey = deriveKey(master, h.id, "file-mac");
    if (!fileKey)
        return std::unexpected(fileKey.error());
    std::array<uint8_t, crypto::kMacSize> mac;
    const size_t macAt = file.size() - crypto::kMacSize;
    crypto::mac(mac, file.first(macAt), fileKey->span().first<crypto::kKeySize>());
    if (!crypto::equal(mac, file.subspan(macAt)))
        return fail(Errc::AuthFailed);

    const ByteView index = file.subspan(kHeaderSize + h.recipientBytes, static_cast<size_t>(h.indexBytes));
    const ByteView payloads =
            file.subspan(kHeaderSize + h.recipientBytes + h.indexBytes, static_cast<size_t>(h.payloadBytes));
    auto indexKey = deriveKey(master, h.id, "index");
    if (!indexKey)
        return std::unexpected(indexKey.error());
    Bytes plain(index.size() - crypto::kNonceSize - crypto::kTagSize);
    if (!crypto::aeadDecrypt(plain, index.subspan(crypto::kNonceSize), file.first(kHeaderSize),
                             index.first<crypto::kNonceSize>(), indexKey->span().first<crypto::kKeySize>()))
        return fail(Errc::AuthFailed);
    auto entries = parseIndex(plain, payloads);
    if (!entries)
        return std::unexpected(entries.error());
    return Vault{ h.id, h.epoch, (h.flags & kFlagSso) != 0, std::move(outer->recipients), std::move(*entries) };
}

Result<IndexBytes> encodeIndex(const std::vector<Entry> &entries)
{
    if (entries.size() > std::numeric_limits<uint32_t>::max())
        return fail(Errc::TooLarge);
    Writer payloads;
    Writer index;
    index.u32(static_cast<uint32_t>(entries.size()));
    for (const Entry &e : entries) {
        if (auto checked = checkEntry(e); !checked)
            return std::unexpected(checked.error());
        index.bytes(e.id);
        index.bytes(ownerField(e.owner));
        index.u8(static_cast<uint8_t>(e.collection.size()));
        index.bytes(view(e.collection));
        index.u16(static_cast<uint16_t>(e.label.size()));
        index.bytes(view(e.label));
        index.u16(static_cast<uint16_t>(e.attributes.size()));
        for (const Attribute &a : e.attributes) {
            index.u8(static_cast<uint8_t>(a.name.size()));
            index.bytes(view(a.name));
            index.u16(static_cast<uint16_t>(a.value.size()));
            index.bytes(view(a.value));
        }
        index.u8(static_cast<uint8_t>(e.contentType.size()));
        index.bytes(view(e.contentType));
        index.u64(e.created);
        index.u64(e.modified);
        index.u64(e.recordVersion);
        index.u32(e.policy);
        index.bytes(e.wrappedKey);
        index.u64(payloads.size());
        index.u32(static_cast<uint32_t>(e.record.size()));
        payloads.bytes(e.record);
    }
    return IndexBytes{ index.take(), payloads.take() };
}

Result<Bytes> writeVault(Vault &vault, crypto::Key master)
{
    if (vault.recipients.empty() || vault.recipients.size() > kMaxRecipients)
        return fail(Errc::Malformed);
    auto index = encodeIndex(vault.entries);
    if (!index)
        return std::unexpected(index.error());

    Writer table;
    for (const Recipient &r : vault.recipients) {
        table.u16(r.type);
        table.u16(r.flags);
        table.u32(static_cast<uint32_t>(r.body.size()));
        table.bytes(r.body);
    }

    Header h;
    h.version = kVersion;
    h.suite = kSuite;
    h.flags = vault.sso ? kFlagSso : 0;
    h.id = vault.id;
    h.epoch = vault.epoch + 1;
    h.recipients = static_cast<uint16_t>(vault.recipients.size());
    h.recipientBytes = static_cast<uint32_t>(table.size());
    h.indexBytes = crypto::kNonceSize + index->plain.size() + crypto::kTagSize;
    h.payloadBytes = index->payloads.size();
    if (table.size() > kMaxRecipientBytes || h.indexBytes > kMaxIndexBytes || h.payloadBytes > kMaxPayloadBytes)
        return fail(Errc::TooLarge);

    auto indexKey = deriveKey(master, h.id, "index");
    auto fileKey = deriveKey(master, h.id, "file-mac");
    if (!indexKey || !fileKey)
        return fail(Errc::ArenaFull);
    Writer file;
    const Bytes header = headerBytes(h);
    file.bytes(header);
    file.bytes(table.data());
    std::array<uint8_t, crypto::kNonceSize> nonce;
    crypto::randomBytes(nonce);
    file.bytes(nonce);
    file.bytes(crypto::aeadEncrypt(index->plain, header, nonce, indexKey->span().first<crypto::kKeySize>()));
    file.bytes(index->payloads);
    std::array<uint8_t, crypto::kMacSize> mac;
    crypto::mac(mac, file.data(), fileKey->span().first<crypto::kKeySize>());
    file.bytes(mac);
    vault.epoch = h.epoch;
    return file.take();
}

namespace {

// Seals value into entry under a fresh data key, at the record version of the vault's next write.
Result<void> seal(const Vault &vault, crypto::Key master, Entry &entry, ByteView value)
{
    if (value.size() > kMaxSecret)
        return fail(Errc::TooLarge);
    entry.recordVersion = vault.epoch + 1;
    auto key = ownerKey(master, vault.id, entry.owner);
    auto dataKey = secureArena().allocate(crypto::kKeySize);
    auto padded = secureArena().allocate(crypto::paddedSize(value.size(), kPadBlock));
    if (!key || !dataKey || !padded)
        return fail(Errc::ArenaFull);
    crypto::randomBytes(dataKey->span());
    const crypto::Key dk = dataKey->span().first<crypto::kKeySize>();

    std::array<uint8_t, crypto::kNonceSize> nonce;
    crypto::randomBytes(nonce);
    const Bytes wrapped = crypto::aeadEncrypt(dk, keyAad(vault.id, entry.owner, entry.id), nonce,
                                              key->span().first<crypto::kKeySize>());
    std::ranges::copy(nonce, entry.wrappedKey.begin());
    std::ranges::copy(wrapped, entry.wrappedKey.begin() + crypto::kNonceSize);

    std::ranges::copy(value, padded->data());
    if (!crypto::pad(padded->span(), value.size(), kPadBlock))
        return fail(Errc::Malformed);
    crypto::randomBytes(nonce);
    entry.record.assign(nonce.begin(), nonce.end());
    const Bytes sealed = crypto::aeadEncrypt(
            padded->span(), recordAad(vault.id, entry.owner, entry.id, entry.recordVersion), nonce, dk);
    entry.record.insert(entry.record.end(), sealed.begin(), sealed.end());
    return {};
}

} // namespace

Result<SecretId> putSecret(Vault &vault, crypto::Key master, Entry entry, ByteView value)
{
    if (value.size() > kMaxSecret)
        return fail(Errc::TooLarge);
    if (auto checked = checkEntry(entry); !checked)
        return std::unexpected(checked.error());
    crypto::randomBytes(entry.id);
    entry.created = entry.modified = static_cast<uint64_t>(std::time(nullptr));
    if (auto sealed = seal(vault, master, entry, value); !sealed)
        return std::unexpected(sealed.error());
    const SecretId id = entry.id;
    vault.entries.push_back(std::move(entry));
    return id;
}

Result<void> setSecret(Vault &vault, crypto::Key master, ByteView owner, const SecretId &id, ByteView value)
{
    const auto entry = std::ranges::find_if(
            vault.entries, [&](const Entry &e) { return e.id == id && std::ranges::equal(e.owner, owner); });
    if (entry == vault.entries.end())
        return fail(Errc::NotFound);
    Entry next = *entry;
    if (auto sealed = seal(vault, master, next, value); !sealed)
        return std::unexpected(sealed.error());
    next.modified = static_cast<uint64_t>(std::time(nullptr));
    *entry = std::move(next);
    return {};
}

Result<void> rewrapKeys(Vault &vault, crypto::Key from, crypto::Key to)
{
    // K_owner under both masters once per owner (two arena slots each; a vault's owners are its programs), and the new
    // wraps aside until every entry has one.
    std::map<Bytes, std::pair<SecureBuffer, SecureBuffer>> keys;
    std::vector<std::array<uint8_t, kWrapSize>> wrapped(vault.entries.size());
    auto dataKey = secureArena().allocate(crypto::kKeySize);
    if (!dataKey)
        return fail(Errc::ArenaFull);
    for (size_t i = 0; i < vault.entries.size(); ++i) {
        const Entry &e = vault.entries[i];
        auto k = keys.find(e.owner);
        if (k == keys.end()) {
            auto oldKey = ownerKey(from, vault.id, e.owner);
            auto newKey = ownerKey(to, vault.id, e.owner);
            if (!oldKey || !newKey)
                return fail(Errc::ArenaFull);
            k = keys.emplace(e.owner, std::pair{ std::move(*oldKey), std::move(*newKey) }).first;
        }
        const Bytes aad = keyAad(vault.id, e.owner, e.id);
        const ByteView old = e.wrappedKey;
        if (!crypto::aeadDecrypt(dataKey->span(), old.subspan(crypto::kNonceSize), aad, old.first<crypto::kNonceSize>(),
                                 k->second.first.span().first<crypto::kKeySize>()))
            return fail(Errc::AuthFailed);
        std::array<uint8_t, crypto::kNonceSize> nonce;
        crypto::randomBytes(nonce);
        const Bytes sealed =
                crypto::aeadEncrypt(dataKey->span(), aad, nonce, k->second.second.span().first<crypto::kKeySize>());
        std::ranges::copy(nonce, wrapped[i].begin());
        std::ranges::copy(sealed, wrapped[i].begin() + crypto::kNonceSize);
    }
    for (size_t i = 0; i < vault.entries.size(); ++i)
        vault.entries[i].wrappedKey = wrapped[i];
    return {};
}

Result<SecureBuffer> getSecret(const Vault &vault, crypto::Key master, ByteView owner, const SecretId &id)
{
    const auto entry = std::ranges::find_if(vault.entries, [&](const Entry &e) { return e.id == id; });
    if (entry == vault.entries.end())
        return fail(Errc::NotFound);
    if (owner.empty() || owner.size() > 255)
        return fail(Errc::AuthFailed);

    auto key = ownerKey(master, vault.id, owner);
    auto dataKey = secureArena().allocate(crypto::kKeySize);
    auto value = secureArena().allocate(entry->record.size() - kRecordOverhead);
    if (!key || !dataKey || !value)
        return fail(Errc::ArenaFull);
    const ByteView wrapped = entry->wrappedKey;
    if (!crypto::aeadDecrypt(dataKey->span(), wrapped.subspan(crypto::kNonceSize), keyAad(vault.id, owner, id),
                             wrapped.first<crypto::kNonceSize>(), key->span().first<crypto::kKeySize>()))
        return fail(Errc::AuthFailed);
    const ByteView record = entry->record;
    if (!crypto::aeadDecrypt(value->span(), record.subspan(crypto::kNonceSize),
                             recordAad(vault.id, owner, id, entry->recordVersion), record.first<crypto::kNonceSize>(),
                             dataKey->span().first<crypto::kKeySize>()))
        return fail(Errc::AuthFailed);
    const auto length = crypto::unpad(value->span(), kPadBlock);
    if (!length)
        return fail(Errc::Malformed);
    value->shrink(*length);
    return value;
}

} // namespace bsecret::vault
