// SPDX-License-Identifier: GPL-3.0-or-later
// bsecret-tpm-live: one wrap -> unwrap round trip on a real TPM, with timings.
//   bsecret-tpm-live [TCTI]      (default device:/dev/tpmrm0)
// Real-TPM rules: the PIN is generated here and the same bytes seal and unseal, so no wrong PIN
// ever reaches the TPM (each would count against its dictionary-attack counter, shared with every
// other user of the TPM); a failure is reported, never retried. Transient objects only, all flushed;
// nothing is written to NV or made persistent. Check TPM2_PT_LOCKOUT_COUNTER before and after
// (tpm2_getcap properties-variable): it must not move.
// Not part of ctest: tests/TpmTests.cpp covers the refusal paths on a software TPM.
#include "custody/tpm/Tpm.hpp"

#include <chrono>
#include <cstdio>

using namespace bsecret;
using Clock = std::chrono::steady_clock;

namespace {

double since(Clock::time_point t0)
{
    return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
}

int failed(const char *step, const Error &e)
{
    std::printf("  %-24s FAILED: %s (detail 0x%lX)\nFAILED\n", step, errorText(e.code),
                static_cast<unsigned long>(e.detail));
    return 1;
}

} // namespace

int main(int argc, char **argv)
{
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    if (argc > 2) {
        std::fprintf(stderr, "usage: %s [TCTI]\n", argv[0]);
        return 2;
    }
    const std::string tcti = argc == 2 ? argv[1] : "device:/dev/tpmrm0";
    secureArena();
    std::printf("TCTI %s\n", tcti.c_str());

    // A 16-character hex PIN from 8 random bytes: text, as Tpm.hpp asks.
    auto raw = secureArena().allocate(8);
    auto pin = secureArena().allocate(16);
    auto master = secureArena().allocate(vault::kMasterSize);
    if (!raw || !pin || !master)
        return 2;
    crypto::randomBytes(raw->span());
    for (size_t i = 0; i < raw->size(); ++i) {
        pin->data()[2 * i] = static_cast<uint8_t>("0123456789abcdef"[raw->data()[i] >> 4]);
        pin->data()[2 * i + 1] = static_cast<uint8_t>("0123456789abcdef"[raw->data()[i] & 15]);
    }
    raw->reset();
    crypto::randomBytes(master->span());
    vault::VaultId id;
    crypto::randomBytes(id);

    auto t0 = Clock::now();
    auto recipient = tpm::wrap(tcti, pin->span(), id, master->span().first<crypto::kKeySize>());
    if (!recipient)
        return failed("wrap", recipient.error());
    const auto body = vault::parseTpm(*recipient);
    std::printf("  %-24s %8.1f ms  TPM2B_PUBLIC %zu, TPM2B_PRIVATE %zu, body %zu bytes\n", "wrap (seal a KEK)",
                since(t0), body ? body->publicArea.size() : 0, body ? body->privateArea.size() : 0,
                recipient->body.size());

    t0 = Clock::now();
    auto unwrapped = tpm::unwrap(tcti, pin->span(), *recipient, id);
    pin->reset();
    if (!unwrapped)
        return failed("unwrap", unwrapped.error());
    const bool same = crypto::equal(unwrapped->span(), master->span());
    std::printf("  %-24s %8.1f ms  master %s\n", "unwrap (unseal the KEK)", since(t0),
                same ? "RECOVERED, identical" : "DIFFERENT");
    std::puts(same ? "PASSED" : "FAILED");
    return same ? 0 : 1;
}
