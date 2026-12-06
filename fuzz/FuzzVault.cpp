// SPDX-License-Identifier: GPL-3.0-or-later
// libFuzzer target for everything a planted or corrupted vault file reaches: the header and
// recipient table (unauthenticated), the recipient bodies (with the TPM custody built, also the
// TSS unmarshalling of a type 3 recipient's blobs), openVault with the master the seed corpus is
// written with (so seeds pass the FileMAC), and the index parser on its own.
#include "vault/Vault.hpp"
#ifdef BSECRET_HAVE_TPM
#  include "custody/tpm/Tpm.hpp"
#endif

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
            if (const auto tpm = parseTpm(r)) {
#ifdef BSECRET_HAVE_TPM
                (void)tpm::validBlobs(*tpm);
#endif
            }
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
