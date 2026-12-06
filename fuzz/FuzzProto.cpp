// SPDX-License-Identifier: GPL-3.0-or-later
// libFuzzer target for every protocol decoder (docs/protocols.md): native requests and replies, the
// broker <-> core wrappers (and the client message inside), prompts and answers. The encodings are
// canonical, so the oracle is strict: whatever a decoder accepts must encode back to the same bytes.
#include "proto/CoreChannel.hpp"
#include "proto/Native.hpp"
#include "proto/Prompt.hpp"

#include <algorithm>

using namespace bsecret;
using namespace bsecret::proto;

namespace {

uint8_t g_out[kMaxCoreMessage];

void same(const Result<ByteView> &encoded, ByteView in)
{
    if (!encoded || !std::ranges::equal(*encoded, in))
        __builtin_trap();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const ByteView in(data, size);
    if (auto r = decodeRequest(in))
        same(encodeRequest(g_out, r->header.id, r->request), in);
    if (auto r = decodeReply(in)) {
        const auto op = static_cast<Op>(r->header.type);
        same(r->status ? encodeError(g_out, op, r->header.id, *r->status)
                       : encodeReply(g_out, op, r->header.id, r->body),
             in);
    }
    if (auto f = decodeForward(in)) {
        (void)decodeRequest(f->message);
        same(encodeForward(g_out, *f), in);
    }
    if (auto b = decodeBack(in)) {
        (void)decodeReply(b->message);
        same(encodeBack(g_out, *b), in);
    }
    if (auto p = decodePrompt(in))
        same(encodePrompt(g_out, p->header.id, p->prompt), in);
    if (auto a = decodeAnswer(in)) {
        same(a->status ? encodeAnswerError(g_out, a->header.type, a->header.id, *a->status)
                       : encodeAnswer(g_out, a->header.type, a->header.id, a->answer),
             in);
    }
    return 0;
}
