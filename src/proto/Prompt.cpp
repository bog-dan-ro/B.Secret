// SPDX-License-Identifier: LGPL-3.0-or-later
#include "Prompt.hpp"

namespace bsecret::proto {

namespace {

constexpr uint16_t kTypes[] = { kUnlockPrompt,       kConsentPrompt,   kStateNote,
                                kConfirmEnrolPrompt, kNewSecretPrompt, kShowSecretPrompt };
static_assert(std::size(kTypes) == std::variant_size_v<Prompt>);

constexpr size_t kMaxItems = 16;

bool answerable(uint16_t type)
{
    return type == kUnlockPrompt || type == kConsentPrompt || type == kConfirmEnrolPrompt || type == kNewSecretPrompt
            || type == kShowSecretPrompt;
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
    return promptType == kUnlockPrompt || promptType == kNewSecretPrompt;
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
    if (!answerable(promptType) || takesSecret(promptType) != std::holds_alternative<UnlockAnswer>(answer))
        return fail(Errc::Malformed);
    SpanWriter w(out);
    wire::writeHeader(w, promptType | kReplyBit, id);
    wire::writeStatus(w, std::nullopt);
    if (const auto *unlock = std::get_if<UnlockAnswer>(&answer)) {
        if (unlock->cancelled) {
            w.u8(0);
        } else {
            if (unlock->pin.empty() || unlock->pin.size() > kMaxPin)
                return fail(Errc::Malformed);
            w.u8(1);
            w.u8(static_cast<uint8_t>(unlock->pin.size()));
            w.bytes(unlock->pin);
        }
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
    if (!takesSecret(type))
        d.answer = Consent::Deny;
    if (!*status) {
        const uint8_t a = in.u8();
        if (takesSecret(type)) {
            UnlockAnswer u;
            u.cancelled = a == 0;
            if (a == 1) {
                const uint8_t n = in.u8();
                if (n < 1 || n > kMaxPin)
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
