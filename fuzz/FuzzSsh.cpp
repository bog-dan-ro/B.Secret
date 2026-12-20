// SPDX-License-Identifier: GPL-3.0-or-later
// libFuzzer target for B.Secret's SSH agent parsers (src/proto/SshAgent.*), which read what any program of
// the user sends to the agent socket, what ssh's command line holds, and the user's known_hosts files. The
// first byte picks the parser; the rest is its input. Oracles: a card signature converted to SSH's form
// parses back with r and s of at most 48 bytes; base64 decoded data encodes and decodes to itself; a
// destination is a lowercase host-name; every known_hosts field keeps its bound. Seeds: bsecret-fuzz-seeds.
#include "proto/SshAgent.hpp"

#include <string>
#include <vector>

using namespace bsecret;
using namespace bsecret::proto::ssh;

namespace {

void check(bool ok)
{
    if (!ok)
        __builtin_trap();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;
    const ByteView in(data + 1, size - 1);
    const std::string_view text(reinterpret_cast<const char *>(in.data()), in.size());
    switch (data[0] % 8) {
    case 0: {
        const auto r = decodeAgentRequest(in);
        if (!r)
            break;
        if (const auto *b = std::get_if<SessionBind>(&*r)) {
            parsePublicKey(b->hostKey);
            parseSignature(b->signature);
        } else if (const auto *s = std::get_if<SignRequest>(&*r)) {
            parsePublicKey(s->key);
            parseUserAuth(s->data);
        }
        break;
    }
    case 1:
        parsePublicKey(in);
        break;
    case 2:
        parseSignature(in);
        break;
    case 3:
        parseUserAuth(in);
        break;
    case 4:
        if (const auto blob = p384SignatureBlob(in)) {
            const auto sig = parseSignature(*blob);
            check(sig && sig->algorithm == "ecdsa-sha2-nistp384" && sig->r.size() <= 48 && sig->s.size() <= 48);
        }
        break;
    case 5:
        if (const auto bytes = unbase64(text)) {
            const auto again = unbase64(base64(*bytes));
            check(again && *again == *bytes);
        }
        break;
    case 6: {
        std::vector<std::string> argv{ "ssh" };
        for (size_t start = 0; start <= text.size();) {
            const size_t end = std::min(text.find('\0', start), text.size());
            argv.emplace_back(text.substr(start, end - start));
            start = end + 1;
        }
        if (const auto d = sshDestination(argv)) {
            check(!d->host.empty() && d->host.size() <= 253 && d->port != 0);
            for (char c : d->host)
                check(!(c >= 'A' && c <= 'Z') && c != ' ' && c != '\n' && c != '[');
        }
        break;
    }
    case 7: {
        static const Bytes key = [] {
            Bytes k;
            for (uint8_t b : { uint8_t{ 0 }, uint8_t{ 0 }, uint8_t{ 0 }, uint8_t{ 11 } })
                k.push_back(b);
            for (char c : std::string_view("ssh-ed25519"))
                k.push_back(static_cast<uint8_t>(c));
            for (uint8_t b : { uint8_t{ 0 }, uint8_t{ 0 }, uint8_t{ 0 }, uint8_t{ 32 } })
                k.push_back(b);
            k.resize(k.size() + 32, 1);
            return k;
        }();
        for (const std::string &field : knownHostsFor(text, key, 8, 1024))
            check(field.size() <= 1024 && !field.empty());
        break;
    }
    }
    return 0;
}
