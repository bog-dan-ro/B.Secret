// SPDX-License-Identifier: GPL-3.0-or-later
// bsecret-askpass [PROMPT]: SSH_ASKPASS and GIT_ASKPASS for a B.QS session (handoff 05, A). The question
// goes to B.Secret, which has B.QS draw it with the program that ran this one (and who started that) above
// the text; the answer is printed on stdout with a newline. Nothing is stored or cached.
// SSH_ASKPASS_PROMPT=confirm asks yes or no (exit 0 = yes, no output), =none only shows the text; a prompt
// starting with "Username" takes a visible answer. Exit 1 when cancelled or refused, 2 on a usage error.
#include "Client.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string_view>
#include <unistd.h>

using namespace bsecret;
using namespace bsecret::proto;

namespace {

AskKind kindOf(std::string_view prompt)
{
    const char *mode = std::getenv("SSH_ASKPASS_PROMPT");
    if (mode && std::strcmp(mode, "confirm") == 0)
        return AskKind::Confirm;
    if (mode && std::strcmp(mode, "none") == 0)
        return AskKind::Message;
    if (prompt.starts_with("Username"))
        return AskKind::Text;
    return AskKind::Secret;
}

bool writeAll(ByteView b)
{
    while (!b.empty()) {
        const ssize_t n = write(STDOUT_FILENO, b.data(), b.size());
        if (n <= 0)
            return false;
        b = b.subspan(static_cast<size_t>(n));
    }
    return true;
}

} // namespace

int main(int argc, char **argv)
{
    if (argc > 2) {
        std::fputs("usage: bsecret-askpass [PROMPT]\n", stderr);
        return 2;
    }
    std::string_view prompt = argc == 2 ? argv[1] : "";
    if (prompt.size() > kMaxAskText)
        prompt = prompt.substr(0, kMaxAskText);
    const AskKind kind = kindOf(prompt);

    auto client = cli::Client::connect();
    if (!client) {
        std::fprintf(stderr, "bsecret-askpass: no B.Secret in this session: %s\n", errorText(client.error().code));
        return 1;
    }
    auto reply = (*client)->call(AskRequest{ kind, {}, prompt, {}, {}, {}, {} });
    if (!reply) {
        std::fprintf(stderr, "bsecret-askpass: %s\n", errorText(reply.error().code));
        return 1;
    }
    if (reply->status) {
        std::fprintf(stderr, "bsecret-askpass: %s\n", errorText(reply->status->code));
        return 1;
    }
    const auto &answer = std::get<AskReply>(reply->body);
    if (!answer.yes)
        return 1;
    if (kind == AskKind::Confirm || kind == AskKind::Message)
        return 0;
    // The value is in the client's SecureArena buffer; it goes straight to the pipe.
    return writeAll(answer.value) && writeAll(view("\n")) ? 0 : 1;
}
