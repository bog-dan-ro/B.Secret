// SPDX-License-Identifier: GPL-3.0-or-later
// bsecret-piv-live: one wrap -> unlock -> reset round trip on a real card, slot 83 (P-384) only.
//   bsecret-piv-live [--readonly] [--record FILE] < pin
// readSlotKey, wrap a random master (host only), pinTries, unwrap (VERIFY + GENERAL
// AUTHENTICATE, card reset), pinTries again: the PIN must not be verified any more.
// Test-card rules: no VERIFY unless the counter is full (5, PivApplet's default), one VERIFY,
// never retried; --readonly stops before it. --record writes the sessions for ReplayTransport.
// Not part of ctest: it needs the card, and a logind seat session for a non-root user.
#include "Transcript.hpp"
#include "custody/piv/PcscTransport.hpp"
#include "custody/piv/Piv.hpp"

#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <unistd.h>

using namespace bsecret;
using Clock = std::chrono::steady_clock;

namespace {

constexpr uint8_t kSlot = 0x83; // a P-384 test key on the test card
constexpr int kFullCounter = 5;

double since(Clock::time_point t0)
{
    return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
}

int failed(const char *step, const Error &e)
{
    std::printf("  %-28s FAILED: %s (detail 0x%lX)\nFAILED\n", step, errorText(e.code),
                static_cast<unsigned long>(e.detail));
    return 1;
}

} // namespace

int main(int argc, char **argv)
{
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    bool readonly = false;
    const char *record = nullptr;
    for (int i = 1; i < argc; ++i) {
        if (!std::strcmp(argv[i], "--readonly"))
            readonly = true;
        else if (!std::strcmp(argv[i], "--record") && i + 1 < argc)
            record = argv[++i];
        else {
            std::fprintf(stderr, "usage: %s [--readonly] [--record FILE] < pin\n", argv[0]);
            return 2;
        }
    }
    secureArena();
    std::printf("uid %d, slot %02X, %s\n", getuid(), kSlot, readonly ? "read-only (no VERIFY)" : "round trip");

    auto pin = secureArena().allocate(16);
    if (!pin)
        return 2;
    size_t pinLength = 0;
    if (!readonly) {
        const ssize_t n = read(STDIN_FILENO, pin->data(), pin->size());
        pinLength = n > 0 ? static_cast<size_t>(n) : 0;
        while (pinLength > 0 && (pin->data()[pinLength - 1] == '\n' || pin->data()[pinLength - 1] == '\r'))
            --pinLength;
        if (pinLength < 6 || pinLength > 8) {
            std::puts("PIN must be 6-8 characters on stdin");
            return 2;
        }
        pin->shrink(pinLength);
    }

    piv::PcscTransport pcsc;
    test::RecordingTransport card(pcsc);

    auto t0 = Clock::now();
    auto key = piv::readSlotKey(card, kSlot);
    if (!key)
        return failed("read slot key", key.error());
    std::printf("  %-28s %8.1f ms  alg %02X, point %02X%02X%02X..., %s connect\n", "read slot key (session 1)",
                since(t0), key->alg, key->point[0], key->point[1], key->point[2],
                pcsc.exclusive() ? "EXCLUSIVE" : "SHARED");

    vault::VaultId id;
    crypto::randomBytes(id);
    auto master = secureArena().allocate(vault::kMasterSize);
    if (!master)
        return 2;
    crypto::randomBytes(master->span());
    t0 = Clock::now();
    auto recipient = piv::wrap(*key, view("live test"), id, master->span().first<crypto::kKeySize>());
    if (!recipient)
        return failed("wrap", recipient.error());
    std::printf("  %-28s %8.1f ms  (host only)\n", "wrap master to slot 83", since(t0));

    t0 = Clock::now();
    auto tries = piv::pinTries(card);
    if (!tries)
        return failed("PIN tries", tries.error());
    std::printf("  %-28s %8.1f ms  %d\n", "PIN tries (session 2)", since(t0), *tries);
    if (readonly) {
        std::puts("PASSED");
        return 0;
    }
    if (*tries != kFullCounter) {
        std::printf("  PIN counter %d, not %d: no VERIFY on a counter that is not full\nFAILED\n", *tries,
                    kFullCounter);
        return 1;
    }

    const Bytes recordedPin = record ? Bytes(pin->data(), pin->data() + pin->size()) : Bytes{};
    t0 = Clock::now();
    auto unwrapped = piv::unwrap(card, pin->span(), *tries, *recipient, id);
    pin->reset();
    if (!unwrapped)
        return failed("unwrap", unwrapped.error());
    const bool same = crypto::equal(unwrapped->span(), master->span());
    std::printf("  %-28s %8.1f ms  master %s\n", "unwrap (session 3, reset)", since(t0),
                same ? "RECOVERED, identical" : "DIFFERENT");

    t0 = Clock::now();
    auto after = piv::pinTries(card);
    if (!after)
        return failed("PIN tries after", after.error());
    const bool notVerified = *after == kFullCounter;
    std::printf("  %-28s %8.1f ms  %d (%s)\n", "PIN tries after (session 4)", since(t0), *after,
                *after == piv::kPinVerified ? "STILL VERIFIED"
                        : notVerified       ? "not verified"
                                            : "unexpected");

    if (record) {
        test::Transcript t;
        t.values["vault_id"] = Bytes(id.begin(), id.end());
        t.values["recipient"] = recipient->body;
        t.values["master"] = Bytes(master->data(), master->data() + master->size());
        t.values["pin"] = recordedPin; // the test card's PIN, the PIV default
        t.events = card.events;
        std::ofstream(record) << test::formatTranscript(t);
        std::printf("  transcript written to %s\n", record);
    }
    const bool ok = same && notVerified;
    std::puts(ok ? "PASSED" : "FAILED");
    return ok ? 0 : 1;
}
