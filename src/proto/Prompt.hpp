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
constexpr uint16_t kAskPrompt = 0x0206;
constexpr uint16_t kSshSignPrompt = 0x0207;
// Single sign-on (handoff 05, A3): a question B.QS answers without drawing anything, and a prompt.
constexpr uint16_t kLaunchQuery = 0x0208;
constexpr uint16_t kConfirmSsoPrompt = 0x0209;
// The manager (handoff 10, docs/manager.md): may the B.Secret manager see and change every program's entries until
// the vault locks?
constexpr uint16_t kManagerAccessPrompt = 0x020A;
constexpr size_t kMaxProgram = 4096; // a launch record's program path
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
    bool always = false; // u8: whether Consent::AllowAlways ("always for this program") may be offered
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
// Another program's question (native Ask): B.QS draws it apart from B.Secret's own prompts, with the
// requester above the program's text, and never with B.Secret's mark. Only the executables are verified;
// names and texts are what the programs say.
struct AskPrompt
{
    std::string_view exe; // u16 length: the helper that asked (bsecret-askpass, pinentry-bsecret, ...)
    std::string_view requester; // u16 length: the helper's parent's executable; empty: not identifiable
    std::string_view requesterName; // u8 length: the parent's own name for itself (comm)
    std::string_view starter; // u16 length: the requester's parent's executable; empty: not identifiable
    std::string_view starterName; // u8 length
    std::string_view reported; // u8 length: what the requester reports about its own client
    AskKind kind = AskKind::Secret;
    std::string_view title; // u8 length
    std::string_view description; // u16 length, <= kMaxAskText
    std::string_view prompt; // u8 length
    std::string_view ok; // u8 length
    std::string_view cancel; // u8 length
};
// A signature for ssh (handoff 05, B): "ssh, started by bash, wants to log in as user to host with the key
// ‘PIV AUTH’". host is known_hosts' name for the host, shown only when known_hosts confirms that the host ssh
// was told to reach has the key the server proved it holds; else empty, and B.QS shows the fingerprint.
// With askPin B.QS also asks for the card PIN (B.Secret does not hold it). Answered with an SshAnswer.
struct SshSignPrompt
{
    std::string_view exe; // u16 length: who asks (ssh)
    std::string_view starter; // u16 length: its parent's executable; empty: not identifiable
    std::string_view starterName; // u8 length
    std::string_view user; // u8 length: the account, from what ssh asks to sign
    std::string_view host; // u8 length: empty when not confirmed
    std::string_view fingerprint; // u8 length: the host key's, always
    std::string_view key; // u8 length: the key's label
    bool askPin = false;
    int16_t tries = kTriesUnknown; // with askPin: the PIN tries left
    bool untilLock = false; // whether Consent::AllowUntilLock may be offered (only while the vault is unlocked)
};
// Whether B.QS started the process whose pidfd has this inode from a system desktop entry: answered with a
// LaunchAnswer, the program B.QS exec'd for it (empty: no such launch). Nothing is drawn.
struct LaunchQuery
{
    uint64_t inode = 0;
};
// Turning single sign-on on: B.Secret's own prompt, answered with a Consent (anything but Deny = yes).
struct ConfirmSsoPrompt
{
    std::string_view exe; // u16 length: who asks
};
// The manager's first privileged request after an unlock: B.Secret's own prompt, answered with a Consent (anything
// but Deny = yes, for this manager process until the vault locks).
struct ManagerAccessPrompt
{
    std::string_view exe; // u16 length: the manager
};
using Prompt =
        std::variant<UnlockPrompt, ConsentPrompt, StateNote, ConfirmEnrolPrompt, NewSecretPrompt, ShowSecretPrompt,
                     AskPrompt, SshSignPrompt, LaunchQuery, ConfirmSsoPrompt, ManagerAccessPrompt>;

uint16_t typeOf(const Prompt &prompt);
Result<ByteView> encodePrompt(std::span<uint8_t> out, uint32_t id, const Prompt &prompt);
struct DecodedPrompt
{
    Header header;
    Prompt prompt;
};
Result<DecodedPrompt> decodePrompt(ByteView message);

// B.QS's answers: the reply header and status, then the answer. Unlock, NewSecret and Ask take an
// UnlockAnswer (Ask: also for a confirmation, yes = not cancelled, with no bytes); Consent, ConfirmEnrol,
// ShowSecret, ConfirmSso and ManagerAccess a Consent (anything but Deny = yes); SshSign an SshAnswer; Launch a LaunchAnswer.
struct UnlockAnswer
{
    bool cancelled = true;
    ByteView pin; // unless cancelled: 1..kMaxPin bytes, for Ask 0..kMaxAskAnswer; received into the SecureArena
};
enum class Consent : uint8_t {
    Deny = 0,
    AllowOnce = 1,
    AllowUntilLock = 2,
    AllowAlways = 3, // only to a Consent prompt that offered it: release, and mark the entry (SSO1)
};
// An SshSign prompt's: the choice, and the PIN when the prompt asked for it (never with Deny).
struct SshAnswer
{
    Consent consent = Consent::Deny;
    ByteView pin; // u8 length <= kMaxPin; received into the SecureArena
};
struct LaunchAnswer
{
    std::string_view program; // u16 length <= kMaxProgram; empty: B.QS did not start that process from a system entry
};
using Answer = std::variant<UnlockAnswer, Consent, SshAnswer, LaunchAnswer>;

// Whether a prompt is answered with a secret (UnlockAnswer) rather than a Consent (or an SshAnswer).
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
