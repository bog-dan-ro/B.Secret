// SPDX-License-Identifier: GPL-3.0-or-later
// bsecret-piv-live: one wrap -> unlock -> reset round trip on a real card, slot 83 (P-384) only.
//   bsecret-piv-live [--readonly] [--record FILE] < pin
//   bsecret-piv-live --sign [--record FILE] < pin: the SSH agent's card operations on slot 9A instead
//   (readAuthKey, pinTries, signAuth of a fixed message's SHA-384, the signature checked on the host).
//   bsecret-piv-live --info [--record FILE]: the manager's CardInfo (cardState: no PIN, no try spent).
//   bsecret-piv-live --pin [--record FILE] < pin: the PIN changed to a temporary one and back (CHANGE REFERENCE DATA).
//   bsecret-piv-live --puk [--record FILE] < puk: the PUK changed to a temporary one and back.
//   bsecret-piv-live --unblock [--record FILE] < "puk\npin": RESET RETRY COUNTER with the PUK and the same PIN.
//   bsecret-piv-live --generate SLOT [--record FILE] < management key (hex): a P-384 key in that empty retired slot.
// readSlotKey, wrap a random master (host only), pinTries, unwrap (VERIFY + GENERAL
// AUTHENTICATE, card reset), pinTries again: the PIN must not be verified any more.
// Test-card rules: no VERIFY unless the counter is full (5, PivApplet's default), one VERIFY,
// never retried; --readonly stops before it. The same for the PUK (3): never a wrong PUK, every change undone in the
// same run. --record writes the sessions for ReplayTransport.
// Not part of ctest: it needs the card, and a logind seat session for a non-root user.
#include "Transcript.hpp"
#include "custody/piv/PcscTransport.hpp"
#include "custody/piv/Piv.hpp"
#include "proto/SshAgent.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <unistd.h>

using namespace bsecret;
using Clock = std::chrono::steady_clock;

namespace {

constexpr uint8_t kSlot = 0x83; // a P-384 test key on the test card
constexpr int kFullCounter = 5;
constexpr int kFullPukCounter = 3; // PivApplet's PUK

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

// The SSH agent's part (handoff 05, B): slot 9A's public key, one signature, the card reset.
int sign(ByteView pin, const char *record)
{
    piv::PcscTransport pcsc;
    test::RecordingTransport card(pcsc);
    auto t0 = Clock::now();
    auto key = piv::readAuthKey(card);
    if (!key)
        return failed("read 9A key", key.error());
    std::printf("  %-28s %8.1f ms  alg %02X, point %02X%02X%02X...\n", "read 9A key (session 1)", since(t0), key->alg,
                key->point[0], key->point[1], key->point[2]);
    t0 = Clock::now();
    auto tries = piv::pinTries(card);
    if (!tries)
        return failed("PIN tries", tries.error());
    std::printf("  %-28s %8.1f ms  %d\n", "PIN tries (session 2)", since(t0), *tries);
    if (*tries != kFullCounter) {
        std::printf("  PIN counter %d, not %d: no VERIFY on a counter that is not full\nFAILED\n", *tries,
                    kFullCounter);
        return 1;
    }
    const ByteView message = view("B.Secret SSH agent live signature test");
    std::array<uint8_t, crypto::kSha384Size> digest;
    crypto::sha384(digest, message);
    t0 = Clock::now();
    auto der = piv::signAuth(card, pin, *tries, digest);
    if (!der)
        return failed("sign", der.error());
    std::printf("  %-28s %8.1f ms  DER %zu bytes\n", "sign (session 3, reset)", since(t0), der->size());
    const auto blob = proto::ssh::p384SignatureBlob(*der);
    const auto parsed = blob ? proto::ssh::parseSignature(*blob) : std::nullopt;
    const bool valid = parsed && crypto::ecdsaVerify(crypto::Curve::P384, key->point, message, parsed->r, parsed->s);
    std::printf("  %-28s %s\n", "signature on the host", valid ? "VALID" : "INVALID");
    t0 = Clock::now();
    auto after = piv::pinTries(card);
    if (!after)
        return failed("PIN tries after", after.error());
    std::printf("  %-28s %8.1f ms  %d (%s)\n", "PIN tries after (session 4)", since(t0), *after,
                *after == kFullCounter ? "not verified" : "unexpected");
    if (record) {
        test::Transcript t;
        t.values["point"] = Bytes(key->point.begin(), key->point.end());
        t.values["message"] = Bytes(message.begin(), message.end());
        t.values["signature"] = *der;
        t.values["pin"] = Bytes(pin.begin(), pin.end()); // the test card's PIN, the PIV default
        t.events = card.events;
        std::ofstream(record) << test::formatTranscript(t);
        std::printf("  transcript written to %s\n", record);
    }
    const bool ok = valid && *after == kFullCounter;
    std::puts(ok ? "PASSED" : "FAILED");
    return ok ? 0 : 1;
}

void record(const char *path, test::Transcript &t, const test::RecordingTransport &card)
{
    if (!path)
        return;
    t.events = card.events;
    std::ofstream(path) << test::formatTranscript(t);
    std::printf("  transcript written to %s\n", path);
}

// The manager's card page (handoff 10, stage 3): CardInfo's card state. No PIN, no try spent.
int info(const char *path)
{
    piv::PcscTransport pcsc;
    test::RecordingTransport card(pcsc);
    const auto t0 = Clock::now();
    auto state = piv::cardState(card);
    if (!state)
        return failed("card state", state.error());
    std::printf("  %-28s %8.1f ms  PIN tries %d, PUK tries %d, management key alg %02X, default %s\n",
                "card state (one session)", since(t0), state->pinTries, state->pukTries, state->keyAlg,
                !state->keyDefault           ? "not said"
                        : *state->keyDefault ? "yes"
                                             : "no");
    for (const piv::SlotAlg &k : state->slots)
        std::printf("    slot %02X  alg %02X%s\n", k.slot, k.alg,
                    k.alg == 0              ? " (empty)"
                            : k.alg == 0x14 ? " (P-384)"
                                            : "");
    test::Transcript t;
    record(path, t, card);
    std::puts("PASSED");
    return 0;
}

// Change the PIN (Pin) or the PUK (Puk) to a temporary value and back; each counter must be full first and after.
int change(piv::PinChange what, ByteView value, const char *path)
{
    const bool pin = what == piv::PinChange::Pin;
    const int full = pin ? kFullCounter : kFullPukCounter;
    const ByteView temporary = view(pin ? "13572468" : "86421357");
    piv::PcscTransport pcsc;
    test::RecordingTransport card(pcsc);
    const auto tries = [&]() { return pin ? piv::pinTries(card) : piv::pukTries(card); };
    auto before = tries();
    if (!before)
        return failed("tries", before.error());
    std::printf("  %-28s %d\n", pin ? "PIN tries" : "PUK tries", *before);
    if (*before != full) {
        std::printf("  counter %d, not %d: no change on a counter that is not full\nFAILED\n", *before, full);
        return 1;
    }
    auto t0 = Clock::now();
    if (auto changed = piv::changePin(card, what, value, temporary, full); !changed)
        return failed("change to the temporary value", changed.error());
    std::printf("  %-28s %8.1f ms\n", "changed (reset)", since(t0));
    auto middle = tries();
    t0 = Clock::now();
    auto back = piv::changePin(card, what, temporary, value, middle ? *middle : -1);
    if (!back) {
        std::printf("  !!! the %s is now the temporary value %s: change it back by hand\n", pin ? "PIN" : "PUK",
                    pin ? "13572468" : "86421357");
        return failed("change back", back.error());
    }
    std::printf("  %-28s %8.1f ms\n", "changed back (reset)", since(t0));
    auto after = tries();
    if (!after)
        return failed("tries after", after.error());
    std::printf("  %-28s %d\n", "tries after", *after);
    test::Transcript t;
    t.values["value"] = Bytes(value.begin(), value.end()); // the test card's factory PIN or PUK
    t.values["temporary"] = Bytes(temporary.begin(), temporary.end());
    record(path, t, card);
    const bool ok = *after == full;
    std::puts(ok ? "PASSED" : "FAILED");
    return ok ? 0 : 1;
}

// RESET RETRY COUNTER with the right PUK and the PIN it already has: the PIN's counter full again, nothing else.
int unblock(ByteView puk, ByteView pinValue, const char *path)
{
    piv::PcscTransport pcsc;
    test::RecordingTransport card(pcsc);
    auto pukLeft = piv::pukTries(card);
    auto pinLeft = piv::pinTries(card);
    if (!pukLeft || !pinLeft)
        return failed("tries", !pukLeft ? pukLeft.error() : pinLeft.error());
    std::printf("  PIN tries %d, PUK tries %d\n", *pinLeft, *pukLeft);
    if (*pukLeft != kFullPukCounter) {
        std::puts("  the PUK's counter is not full: no unblock\nFAILED");
        return 1;
    }
    const auto t0 = Clock::now();
    if (auto done = piv::changePin(card, piv::PinChange::Unblock, puk, pinValue, *pukLeft); !done)
        return failed("unblock", done.error());
    std::printf("  %-28s %8.1f ms\n", "unblocked (reset)", since(t0));
    auto pinAfter = piv::pinTries(card);
    auto pukAfter = piv::pukTries(card);
    if (!pinAfter || !pukAfter)
        return failed("tries after", !pinAfter ? pinAfter.error() : pukAfter.error());
    std::printf("  PIN tries %d, PUK tries %d after\n", *pinAfter, *pukAfter);
    test::Transcript t;
    t.values["puk"] = Bytes(puk.begin(), puk.end());
    t.values["pin"] = Bytes(pinValue.begin(), pinValue.end());
    record(path, t, card);
    const bool ok = *pinAfter == kFullCounter && *pukAfter == kFullPukCounter;
    std::puts(ok ? "PASSED" : "FAILED");
    return ok ? 0 : 1;
}

// A P-384 key in an empty retired slot with the management key; the point checked against GET METADATA afterwards.
int generateKey(uint8_t slot, ByteView keyHex, const char *path)
{
    piv::PcscTransport pcsc;
    test::RecordingTransport card(pcsc);
    const uint8_t refs[] = { piv::kManagementKey, slot };
    auto algs = piv::algorithms(card, refs);
    if (!algs)
        return failed("algorithms", algs.error());
    std::printf("  management key alg %02X, slot %02X alg %02X\n", (*algs)[0], slot, (*algs)[1]);
    const size_t size = piv::managementKeySize((*algs)[0]);
    if ((*algs)[1] != 0 || size == 0 || keyHex.size() != 2 * size) {
        std::puts("  the slot holds a key, or the key does not fit the card's algorithm\nFAILED");
        return 1;
    }
    Bytes key(size);
    for (size_t i = 0; i < size; ++i)
        key[i] = static_cast<uint8_t>(std::stoi(std::string(text(keyHex.subspan(2 * i, 2))), nullptr, 16));
    Bytes challenge(
            crypto::blockSize((*algs)[0] == piv::kAlg3Des ? crypto::BlockCipher::TripleDes : crypto::BlockCipher::Aes));
    crypto::randomBytes(challenge);
    const auto t0 = Clock::now();
    auto made = piv::generate(card, slot, (*algs)[0], key, challenge);
    if (!made)
        return failed("generate", made.error());
    std::printf("  %-28s %8.1f ms  point %02X%02X%02X...\n", "generated (reset)", since(t0), made->point[0],
                made->point[1], made->point[2]);
    auto read = piv::readSlotKey(card, slot);
    if (!read)
        return failed("read back", read.error());
    const bool same = read->point == made->point;
    std::printf("  %-28s %s\n", "GET METADATA's point", same ? "THE SAME" : "DIFFERENT");
    test::Transcript t;
    t.values["key"] = key; // the factory management key of the test card
    t.values["challenge"] = challenge;
    t.values["point"] = Bytes(made->point.begin(), made->point.end());
    record(path, t, card);
    std::puts(same ? "PASSED" : "FAILED");
    return same ? 0 : 1;
}

// Everything on stdin, without the trailing newline.
std::string input()
{
    std::string all;
    char buffer[256];
    for (ssize_t n; (n = read(STDIN_FILENO, buffer, sizeof buffer)) > 0;)
        all.append(buffer, static_cast<size_t>(n));
    while (!all.empty() && (all.back() == '\n' || all.back() == '\r'))
        all.pop_back();
    return all;
}

} // namespace

int main(int argc, char **argv)
{
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    bool readonly = false;
    bool signMode = false;
    const char *mode = nullptr; // --info, --pin, --puk, --unblock, --generate
    int slot = 0;
    const char *record = nullptr;
    for (int i = 1; i < argc; ++i) {
        if (!std::strcmp(argv[i], "--readonly"))
            readonly = true;
        else if (!std::strcmp(argv[i], "--sign"))
            signMode = true;
        else if (!std::strcmp(argv[i], "--info") || !std::strcmp(argv[i], "--pin") || !std::strcmp(argv[i], "--puk")
                 || !std::strcmp(argv[i], "--unblock"))
            mode = argv[i];
        else if (!std::strcmp(argv[i], "--generate") && i + 1 < argc) {
            mode = argv[i];
            slot = static_cast<int>(std::strtol(argv[++i], nullptr, 16));
        } else if (!std::strcmp(argv[i], "--record") && i + 1 < argc)
            record = argv[++i];
        else {
            std::fprintf(stderr,
                         "usage: %s [--readonly | --sign | --info | --pin | --puk | --unblock | --generate SLOT] "
                         "[--record FILE] < pin\n",
                         argv[0]);
            return 2;
        }
    }
    secureArena();
    if (mode && !std::strcmp(mode, "--info"))
        return info(record);
    if (mode) {
        const std::string in = input();
        if (!std::strcmp(mode, "--generate"))
            return generateKey(static_cast<uint8_t>(slot), view(in), record);
        if (!std::strcmp(mode, "--unblock")) {
            const size_t newline = in.find('\n');
            if (newline == std::string::npos)
                return 2;
            return unblock(view(std::string_view(in).substr(0, newline)),
                           view(std::string_view(in).substr(newline + 1)), record);
        }
        return change(!std::strcmp(mode, "--pin") ? piv::PinChange::Pin : piv::PinChange::Puk, view(in), record);
    }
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
    if (signMode)
        return sign(pin->span(), record);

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
