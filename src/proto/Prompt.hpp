// SPDX-License-Identifier: LGPL-3.0-or-later
// The prompt channel, bsecret-core <-> B.QS over the socketpair B.QS hands the core as fd 3
// (docs/protocols.md §3, decision 6). The core asks; B.QS draws the prompt and answers. PINs and
// consent answers travel only here, never through the broker.
// To be installed for B.QS (LGPL, include/bsecret/) once B.QS uses it; until then it lives with the
// other codecs.
#pragma once

#include "Wire.hpp"

#include <variant>

namespace bsecret::proto {

constexpr uint16_t kUnlockPrompt = 0x0200;
constexpr uint16_t kConsentPrompt = 0x0201;
constexpr uint16_t kStateNote = 0x0202; // no reply
constexpr uint16_t kConfirmEnrolPrompt = 0x0203;
constexpr uint16_t kNewSecretPrompt = 0x0204;
constexpr uint16_t kShowSecretPrompt = 0x0205;
constexpr size_t kMaxPin = 64;
constexpr int16_t kTriesUnknown = -1;

struct UnlockPrompt
{
    uint16_t custody = 0; // the recipient type to open (vault::kType*)
    std::string_view label; // u8 length
    int16_t tries = kTriesUnknown;
};
struct ConsentPrompt
{
    std::string_view exe; // u16 length: who asks
    std::string_view label; // u16 length: for which secret
    uint8_t op = 0; // the native Op it is about
};
struct StateNote
{
    bool locked = true;
};
// Enrolment (docs/protocols.md §3): the set to create, a new PIN or passphrase, the recovery key.
struct EnrolItem
{
    uint16_t custody = 0;
    std::string_view label; // u8 length
};
struct ConfirmEnrolPrompt
{
    std::string_view exe; // u16 length: who asks
    std::vector<EnrolItem> items; // 1..16
};
struct NewSecretPrompt
{
    uint16_t custody = 0; // TPM: a PIN; passphrase: a passphrase. B.QS asks twice, answers once
};
struct ShowSecretPrompt
{
    uint16_t custody = 0;
    std::string_view text; // u8 length: the recovery key, formatted
};
using Prompt =
        std::variant<UnlockPrompt, ConsentPrompt, StateNote, ConfirmEnrolPrompt, NewSecretPrompt, ShowSecretPrompt>;

uint16_t typeOf(const Prompt &prompt);
Result<ByteView> encodePrompt(std::span<uint8_t> out, uint32_t id, const Prompt &prompt);
struct DecodedPrompt
{
    Header header;
    Prompt prompt;
};
Result<DecodedPrompt> decodePrompt(ByteView message);

// B.QS's answers: the reply header and status, then the answer. Unlock and NewSecret take a secret
// (UnlockAnswer); Consent, ConfirmEnrol and ShowSecret a Consent (anything but Deny = yes).
struct UnlockAnswer
{
    bool cancelled = true;
    ByteView pin; // 1..kMaxPin bytes unless cancelled; the core receives the packet into its SecureArena
};
enum class Consent : uint8_t {
    Deny = 0,
    AllowOnce = 1,
    AllowUntilLock = 2,
};
using Answer = std::variant<UnlockAnswer, Consent>;

// Whether a prompt is answered with a secret (UnlockAnswer) rather than a Consent.
bool takesSecret(uint16_t promptType);
Result<ByteView> encodeAnswer(std::span<uint8_t> out, uint16_t promptType, uint32_t id, const Answer &answer);
Result<ByteView> encodeAnswerError(std::span<uint8_t> out, uint16_t promptType, uint32_t id, Error error);
struct DecodedAnswer
{
    Header header; // type without kReplyBit
    ReplyStatus status;
    Answer answer; // a cancelled UnlockAnswer or Consent::Deny when status is set
};
Result<DecodedAnswer> decodeAnswer(ByteView message);

} // namespace bsecret::proto
