// SPDX-License-Identifier: LGPL-3.0-or-later
#include "Prompt.hpp"

namespace bsecret::proto {

namespace {

constexpr uint16_t kTypes[] = { kUnlockPrompt,    kConsentPrompt,    kStateNote, kConfirmEnrolPrompt,
                                kNewSecretPrompt, kShowSecretPrompt, kAskPrompt, kSshSignPrompt };
static_assert(std::size(kTypes) == std::variant_size_v<Prompt>);

constexpr size_t kMaxItems = 16;

bool answerable(uint16_t type)
{
    return type == kUnlockPrompt || type == kConsentPrompt || type == kConfirmEnrolPrompt || type == kNewSecretPrompt
            || type == kShowSecretPrompt || type == kAskPrompt || type == kSshSignPrompt;
}

// The Answer alternative a prompt type is answered with.
size_t answerIndex(uint16_t type)
{
    if (type == kSshSignPrompt)
        return 2;
    return takesSecret(type) ? 0 : 1;
}

// An answer's byte bounds by prompt type: an Ask's answer may be empty (a confirmation, an empty text).
size_t minAnswer(uint16_t type)
{
    return type == kAskPrompt ? 0 : 1;
}
size_t maxAnswer(uint16_t type)
{
    return type == kAskPrompt ? kMaxAskAnswer : kMaxPin;
}

void body(SpanWriter &out, const UnlockPrompt &p)
{
    if (p.tries < kTriesUnknown)
        return out.fail();
    out.u16(p.custody);
    wire::str8(out, p.label);
    out.u16(static_cast<uint16_t>(p.tries));
}
void body(SpanWriter &out, const ConsentPrompt &p)
{
    wire::str16(out, p.exe);
    wire::str16(out, p.label);
    out.u8(p.op);
}
void body(SpanWriter &out, const StateNote &n)
{
    out.u8(n.locked ? 1 : 0);
}
void body(SpanWriter &out, const ConfirmEnrolPrompt &p)
{
    if (p.items.empty() || p.items.size() > kMaxItems)
        return out.fail();
    wire::str16(out, p.exe);
    out.u8(static_cast<uint8_t>(p.items.size()));
    for (const EnrolItem &i : p.items) {
        out.u16(i.custody);
        wire::str8(out, i.label);
    }
}
void body(SpanWriter &out, const NewSecretPrompt &p)
{
    out.u16(p.custody);
}
void body(SpanWriter &out, const ShowSecretPrompt &p)
{
    out.u16(p.custody);
    wire::str8(out, p.text);
}
void body(SpanWriter &out, const AskPrompt &p)
{
    if (static_cast<uint8_t>(p.kind) < 1 || static_cast<uint8_t>(p.kind) > kLastAskKind
        || p.description.size() > kMaxAskText || p.exe.empty())
        return out.fail();
    wire::str16(out, p.exe);
    wire::str16(out, p.requester);
    wire::str8(out, p.requesterName);
    wire::str16(out, p.starter);
    wire::str8(out, p.starterName);
    wire::str8(out, p.reported);
    out.u8(static_cast<uint8_t>(p.kind));
    wire::str8(out, p.title);
    wire::str16(out, p.description);
    wire::str8(out, p.prompt);
    wire::str8(out, p.ok);
    wire::str8(out, p.cancel);
}

void body(SpanWriter &out, const SshSignPrompt &p)
{
    if (p.exe.empty() || p.fingerprint.empty() || p.tries < kTriesUnknown)
        return out.fail();
    wire::str16(out, p.exe);
    wire::str16(out, p.starter);
    wire::str8(out, p.starterName);
    wire::str8(out, p.user);
    wire::str8(out, p.host);
    wire::str8(out, p.fingerprint);
    wire::str8(out, p.key);
    out.u8(p.askPin ? 1 : 0);
    out.u16(static_cast<uint16_t>(p.tries));
    out.u8(p.untilLock ? 1 : 0);
}

Result<Prompt> readPrompt(uint16_t type, Reader &in)
{
    switch (type) {
    case kUnlockPrompt: {
        UnlockPrompt p;
        p.custody = in.u16();
        p.label = wire::str8(in);
        p.tries = static_cast<int16_t>(in.u16());
        if (p.tries < kTriesUnknown)
            in.fail();
        return p;
    }
    case kConsentPrompt: {
        ConsentPrompt p;
        p.exe = wire::str16(in);
        p.label = wire::str16(in);
        p.op = in.u8();
        return p;
    }
    case kStateNote: {
        const uint8_t locked = in.u8();
        if (locked > 1)
            in.fail();
        return StateNote{ locked == 1 };
    }
    case kConfirmEnrolPrompt: {
        ConfirmEnrolPrompt p;
        p.exe = wire::str16(in);
        const uint8_t count = in.u8();
        if (count < 1 || count > kMaxItems)
            in.fail();
        for (uint8_t i = 0; i < count && in.ok(); ++i) {
            const uint16_t custody = in.u16();
            p.items.push_back({ custody, wire::str8(in) });
        }
        return p;
    }
    case kNewSecretPrompt:
        return NewSecretPrompt{ in.u16() };
    case kShowSecretPrompt: {
        ShowSecretPrompt p;
        p.custody = in.u16();
        p.text = wire::str8(in);
        return p;
    }
    case kAskPrompt: {
        AskPrompt p;
        p.exe = wire::str16(in);
        p.requester = wire::str16(in);
        p.requesterName = wire::str8(in);
        p.starter = wire::str16(in);
        p.starterName = wire::str8(in);
        p.reported = wire::str8(in);
        const uint8_t kind = in.u8();
        p.kind = static_cast<AskKind>(kind);
        p.title = wire::str8(in);
        p.description = wire::str16(in);
        p.prompt = wire::str8(in);
        p.ok = wire::str8(in);
        p.cancel = wire::str8(in);
        if (kind < 1 || kind > kLastAskKind || p.description.size() > kMaxAskText || p.exe.empty())
            in.fail();
        return p;
    }
    case kSshSignPrompt: {
        SshSignPrompt p;
        p.exe = wire::str16(in);
        p.starter = wire::str16(in);
        p.starterName = wire::str8(in);
        p.user = wire::str8(in);
        p.host = wire::str8(in);
        p.fingerprint = wire::str8(in);
        p.key = wire::str8(in);
        const uint8_t askPin = in.u8();
        p.askPin = askPin == 1;
        p.tries = static_cast<int16_t>(in.u16());
        const uint8_t untilLock = in.u8();
        p.untilLock = untilLock == 1;
        if (p.exe.empty() || p.fingerprint.empty() || askPin > 1 || untilLock > 1 || p.tries < kTriesUnknown)
            in.fail();
        return p;
    }
    default:
        return fail(Errc::Unsupported);
    }
}

} // namespace

uint16_t typeOf(const Prompt &prompt)
{
    return kTypes[prompt.index()];
}

bool takesSecret(uint16_t promptType)
{
    return promptType == kUnlockPrompt || promptType == kNewSecretPrompt || promptType == kAskPrompt;
}

Result<ByteView> encodePrompt(std::span<uint8_t> out, uint32_t id, const Prompt &prompt)
{
    SpanWriter w(out);
    wire::writeHeader(w, typeOf(prompt), id);
    std::visit([&](const auto &p) { body(w, p); }, prompt);
    return wire::finish(w);
}

Result<DecodedPrompt> decodePrompt(ByteView message)
{
    if (message.size() > kMaxMessage)
        return fail(Errc::TooLarge);
    Reader in(message);
    auto header = wire::readHeader(in);
    if (!header)
        return std::unexpected(header.error());
    // Built in place: moving a variant with empty-ish alternatives trips GCC's -Wmaybe-uninitialized.
    Result<DecodedPrompt> decoded(std::in_place);
    decoded->header = *header;
    if (auto prompt = readPrompt(header->type, in); !prompt)
        return std::unexpected(prompt.error());
    else
        decoded->prompt = std::move(*prompt);
    if (auto ended = wire::end(in); !ended)
        return std::unexpected(ended.error());
    return decoded;
}

Result<ByteView> encodeAnswer(std::span<uint8_t> out, uint16_t promptType, uint32_t id, const Answer &answer)
{
    if (!answerable(promptType) || answerIndex(promptType) != answer.index())
        return fail(Errc::Malformed);
    SpanWriter w(out);
    wire::writeHeader(w, promptType | kReplyBit, id);
    wire::writeStatus(w, std::nullopt);
    if (const auto *unlock = std::get_if<UnlockAnswer>(&answer)) {
        if (unlock->cancelled) {
            w.u8(0);
        } else {
            if (unlock->pin.size() < minAnswer(promptType) || unlock->pin.size() > maxAnswer(promptType))
                return fail(Errc::Malformed);
            w.u8(1);
            w.u8(static_cast<uint8_t>(unlock->pin.size()));
            w.bytes(unlock->pin);
        }
    } else if (const auto *ssh = std::get_if<SshAnswer>(&answer)) {
        if (ssh->consent > Consent::AllowUntilLock || ssh->pin.size() > kMaxPin
            || (ssh->consent == Consent::Deny && !ssh->pin.empty()))
            return fail(Errc::Malformed);
        w.u8(static_cast<uint8_t>(ssh->consent));
        w.u8(static_cast<uint8_t>(ssh->pin.size()));
        w.bytes(ssh->pin);
    } else {
        const Consent consent = std::get<Consent>(answer);
        if (consent > Consent::AllowUntilLock)
            return fail(Errc::Malformed);
        w.u8(static_cast<uint8_t>(consent));
    }
    return wire::finish(w);
}

Result<ByteView> encodeAnswerError(std::span<uint8_t> out, uint16_t promptType, uint32_t id, Error error)
{
    if (!answerable(promptType))
        return fail(Errc::Malformed);
    SpanWriter w(out);
    wire::writeHeader(w, promptType | kReplyBit, id);
    wire::writeStatus(w, error);
    return wire::finish(w);
}

Result<DecodedAnswer> decodeAnswer(ByteView message)
{
    if (message.size() > kMaxMessage)
        return fail(Errc::TooLarge);
    Reader in(message);
    auto header = wire::readHeader(in);
    if (!header)
        return std::unexpected(header.error());
    const uint16_t type = header->type & ~kReplyBit;
    if (!(header->type & kReplyBit) || !answerable(type))
        return fail(Errc::Malformed);
    header->type = type;
    auto status = wire::readStatus(in);
    if (!status)
        return std::unexpected(status.error());
    DecodedAnswer d{ *header, *status, UnlockAnswer{} };
    if (answerIndex(type) == 1)
        d.answer = Consent::Deny;
    else if (answerIndex(type) == 2)
        d.answer = SshAnswer{};
    if (!*status) {
        const uint8_t a = in.u8();
        if (answerIndex(type) == 2) {
            SshAnswer s;
            s.consent = static_cast<Consent>(a);
            const uint8_t n = in.u8();
            if (a > static_cast<uint8_t>(Consent::AllowUntilLock) || n > kMaxPin || (a == 0 && n != 0))
                in.fail();
            s.pin = in.bytes(n);
            d.answer = s;
        } else if (takesSecret(type)) {
            UnlockAnswer u;
            u.cancelled = a == 0;
            if (a == 1) {
                const uint8_t n = in.u8();
                if (n < minAnswer(type) || n > maxAnswer(type))
                    in.fail();
                u.pin = in.bytes(n);
            } else if (a != 0) {
                in.fail();
            }
            d.answer = u;
        } else {
            if (a > static_cast<uint8_t>(Consent::AllowUntilLock))
                in.fail();
            d.answer = static_cast<Consent>(a);
        }
    }
    if (auto ended = wire::end(in); !ended)
        return std::unexpected(ended.error());
    return d;
}

} // namespace bsecret::proto
