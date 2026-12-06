// SPDX-License-Identifier: GPL-3.0-or-later
// Writes the seed corpus for bsecret-fuzz-vault into DIR: a vault file with one recipient of each
// v1 kind the codec parses (plus an unknown non-critical one; the TPM one is shaped like a sealed
// object's TSS blobs, without a TPM) and three secrets, written with the
// fuzzer's fixed master; and an index plaintext.
#include "custody/Passphrase.hpp"
#include "custody/Recovery.hpp"
#include "vault/Vault.hpp"

#include <algorithm>
#include <cstdio>
#include <string>

using namespace bsecret;
using namespace bsecret::vault;

namespace {

bool save(const std::string &path, ByteView bytes)
{
    FILE *f = std::fopen(path.c_str(), "wb");
    const bool ok = f && std::fwrite(bytes.data(), 1, bytes.size(), f) == bytes.size();
    return f && std::fclose(f) == 0 && ok;
}

Entry meta(std::string_view owner, std::string label, size_t attributes)
{
    Entry e;
    e.owner.assign(owner.begin(), owner.end());
    e.collection = "default";
    e.label = std::move(label);
    for (size_t i = 0; i < attributes; ++i)
        e.attributes.push_back({ "name" + std::to_string(i), "value" });
    e.contentType = "text/plain";
    return e;
}

} // namespace

int main(int argc, char **argv)
{
    if (argc != 2) {
        std::fprintf(stderr, "usage: %s DIR\n", argv[0]);
        return 2;
    }
    const std::string dir = argv[1];
    auto master = secureArena().allocate(kMasterSize);
    auto kek = secureArena().allocate(crypto::kKeySize);
    auto recoveryKey = custody::newRecoveryKey();
    if (!master || !kek || !recoveryKey)
        return 1;
    std::fill(master->data(), master->data() + kMasterSize, uint8_t{ 0x4d });
    crypto::randomBytes(kek->span());
    const crypto::Key m = master->span().first<crypto::kKeySize>();

    Vault v = newVault();
    auto recovery = custody::recoveryRecipient(recoveryKey->span(), v.id, m);
    auto passphrase = custody::passphraseRecipient(view("seed"), { 1, 8 }, v.id, m);
    if (!recovery || !passphrase)
        return 1;
    v.recipients.push_back(std::move(*recovery));
    v.recipients.push_back(std::move(*passphrase));
    // PIV-shaped: the P-256 generator as both points (unwrappable only with kek, which is dropped).
    Bytes g = { 0x04 };
    for (const char *half : { "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
                              "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5" }) {
        for (size_t i = 0; i < 64; i += 2)
            g.push_back(static_cast<uint8_t>(std::stoi(std::string(half + i, 2), nullptr, 16)));
    }
    const Bytes piv = pivPrefix({ 0x82, kAlgP256, g, g, view("seed card") });
    v.recipients.push_back(wrapMaster(kTypePivP256, piv, v.id, kek->span().first<crypto::kKeySize>(), m));
    // TPM-shaped: a TPM2B_PUBLIC of a sealed keyed-hash object as the TSS marshals it (big-endian:
    // size, type KEYEDHASH, nameAlg SHA-256, attributes fixedTPM|fixedParent|userWithAuth, empty
    // policy, scheme NULL, unique = 32-byte digest) and a TPM2B_PRIVATE of 158 opaque bytes.
    Bytes pub = { 0x00, 0x2e, 0x00, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x52, 0x00, 0x00, 0x00, 0x10, 0x00, 0x20 };
    pub.resize(pub.size() + 32, 0x5a);
    Bytes priv = { 0x00, 0x9e };
    priv.resize(priv.size() + 0x9e, 0x3c);
    v.recipients.push_back(
            wrapMaster(kTypeTpm, tpmPrefix({ pub, priv }), v.id, kek->span().first<crypto::kKeySize>(), m));
    v.recipients.push_back(Recipient{ 0x7777, 0, Bytes(kWrapSize + 3, 0xAB) });

    struct Seed
    {
        const char *owner;
        const char *value;
        size_t attributes;
    };
    for (const Seed &s : { Seed{ "exe:/usr/bin/a", "", 0 }, Seed{ "exe:/usr/bin/b", "x", 1 },
                           Seed{ "exe:/usr/bin/c", "a longer secret value", 3 } }) {
        if (!putSecret(v, m, meta(s.owner, "label", s.attributes), view(s.value)))
            return 1;
    }
    auto file = writeVault(v, m);
    auto index = encodeIndex(v.entries);
    if (!file || !index || !save(dir + "/vault", *file) || !save(dir + "/index", index->plain))
        return 1;
    std::printf("seeds written to %s\n", dir.c_str());
    return 0;
}
