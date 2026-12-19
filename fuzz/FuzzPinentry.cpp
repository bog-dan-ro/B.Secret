// SPDX-License-Identifier: GPL-3.0-or-later
// libFuzzer target for pinentry-bsecret's Assuan session (src/cli/Pinentry.*): whatever gpg-agent, or any
// program that runs the pinentry, sends. The input is the request stream, split into lines as
// pinentry_main.cpp does (a line over kMaxLine goes to tooLong()). The asker answers in turn yes with a
// value full of characters the D line must escape, no, and an error. Oracle: every Ask the session builds
// encodes as a native request, i.e. keeps the codec's bounds. Seeds: gpg-agent 2.4.9's conversations
// (bsecret-fuzz-seeds).
#include "cli/Pinentry.hpp"

#include <string>

using namespace bsecret;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static uint8_t buf[proto::kMaxMessage];
    static const uint8_t value[] = "v%\r\nx";
    size_t asks = 0;
    pinentry::Session session(
            [&](const proto::AskRequest &r) -> Result<pinentry::Answer> {
                if (!proto::encodeRequest(buf, 1, r))
                    __builtin_trap(); // the session built an Ask the native codec refuses
                switch (++asks % 3) {
                case 0:
                    return fail(Errc::Policy);
                case 1:
                    return pinentry::Answer{ true, ByteView(value, sizeof value - 1) };
                default:
                    return pinentry::Answer{ false, {} };
                }
            },
            [](ByteView) {});
    session.greet();
    std::string line;
    bool dropping = false;
    for (size_t i = 0; i < size; ++i) {
        const char c = static_cast<char>(data[i]);
        if (c != '\n') {
            if (!dropping && line.size() < pinentry::kMaxLine)
                line.push_back(c);
            else
                dropping = true;
            continue;
        }
        if (dropping)
            session.tooLong();
        else if (!session.line(line))
            return 0;
        line.clear();
        dropping = false;
    }
    return 0;
}
