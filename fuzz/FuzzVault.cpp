// SPDX-License-Identifier: GPL-3.0-or-later
// libFuzzer target for everything a planted or corrupted vault file reaches: the header and
// recipient table (unauthenticated), the recipient bodies, openVault with the master the seed
// corpus is written with (so seeds pass the FileMAC), and the index parser on its own.
#include "vault/Vault.hpp"

using namespace bsecret;
using namespace bsecret::vault;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const ByteView in(data, size);
    if (auto outer = readOuter(in)) {
        for (const Recipient &r : outer->recipients) {
            (void)parsePiv(r);
            (void)parsePassphrase(r);
            (void)parseRecoverySalt(r);
            (void)prefixOf(r);
        }
    }
    static const std::array<uint8_t, kMasterSize> master = [] {
        std::array<uint8_t, kMasterSize> m;
        m.fill(0x4d);
        return m;
    }();
    (void)openVault(in, master);
    static const Bytes payloads(1 << 16);
    (void)parseIndex(in, payloads);
    return 0;
}
