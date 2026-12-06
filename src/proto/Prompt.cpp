// SPDX-License-Identifier: GPL-3.0-or-later
#include "Prompt.hpp"

namespace bsecret::proto {

namespace {

constexpr uint16_t kTypes[] = { kUnlockPrompt, kConsentPrompt, kStateNote };

void body(SpanWriter &out, const UnlockPrompt &p)
{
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

uint16_t typeOf(const Answer &answer)
{
    return std::holds_alternative<UnlockAnswer>(answer) ? kUnlockPrompt : kConsentPrompt;
}

} // namespace

Result<ByteView> encodePrompt(std::span<uint8_t> out, uint32_t id, const Prompt &prompt)
{
    if (const auto *unlock = std::get_if<UnlockPrompt>(&prompt); unlock && unlock->tries < kTriesUnknown)
        return fail(Errc::Malformed);
    SpanWriter w(out);
    wire::writeHeader(w, kTypes[prompt.index()], id);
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
    Prompt prompt;
    switch (header->type) {
    case kUnlockPrompt: {
        UnlockPrompt p;
        p.custody = in.u16();
        p.label = wire::str8(in);
        p.tries = static_cast<int16_t>(in.u16());
        if (p.tries < kTriesUnknown)
            in.fail();
        prompt = p;
        break;
    }
    case kConsentPrompt: {
        ConsentPrompt p;
        p.exe = wire::str16(in);
        p.label = wire::str16(in);
        p.op = in.u8();
        prompt = p;
        break;
    }
    case kStateNote: {
        const uint8_t locked = in.u8();
        if (locked > 1)
            in.fail();
        prompt = StateNote{ locked == 1 };
        break;
    }
    default:
        return fail(Errc::Unsupported);
    }
    if (auto ended = wire::end(in); !ended)
        return std::unexpected(ended.error());
    return DecodedPrompt{ *header, prompt };
}

Result<ByteView> encodeAnswer(std::span<uint8_t> out, uint32_t id, const Answer &answer)
{
    SpanWriter w(out);
    wire::writeHeader(w, typeOf(answer) | kReplyBit, id);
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
    if (promptType != kUnlockPrompt && promptType != kConsentPrompt)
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
    if (!(header->type & kReplyBit) || (type != kUnlockPrompt && type != kConsentPrompt))
        return fail(Errc::Malformed);
    header->type = type;
    auto status = wire::readStatus(in);
    if (!status)
        return std::unexpected(status.error());
    DecodedAnswer d{ *header, *status, UnlockAnswer{} };
    if (type == kConsentPrompt)
        d.answer = Consent::Deny;
    if (!*status) {
        const uint8_t a = in.u8();
        if (type == kUnlockPrompt) {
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
