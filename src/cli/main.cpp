// SPDX-License-Identifier: GPL-3.0-or-later
// bsecret: the command-line client of the native API. Values go in on stdin and come out on stdout as
// they are (no newline added or stripped: store with printf %s). Exit 0 ok, 1 refused or failed, 2 usage.
#include "Client.hpp"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>
#include <unistd.h>
#include <vector>

using namespace bsecret;
using namespace bsecret::proto;

namespace {

constexpr const char *kUsage = R"(usage:
  bsecret status
  bsecret enrol [--card SLOT[:LABEL]]... [--tpm] [--passphrase] [--recovery]
  bsecret store [--replace] [--collection NAME] [--type CONTENT-TYPE] LABEL [NAME=VALUE]... < value
  bsecret search [--collection NAME] [NAME=VALUE]...
  bsecret get ID > value
  bsecret delete ID
  bsecret hmac ID < data
  bsecret derive ID LENGTH [INFO]
  bsecret lock
  bsecret sso on|off
The vault is opened, and every release confirmed, in prompts that B.QS draws.
Enrolment adds the recipients in the order given; SLOT is a retired PIV slot, 82 to 95 (hex).
Single sign-on (sso): while on, a program B.QS started from the applications menu gets the secrets you
allowed it "always" without a prompt, if nothing tampers with it. Turning it on asks you in B.QS.
)";

int usage()
{
    std::fputs(kUsage, stderr);
    return 2;
}

int failed(const Error &e)
{
    std::fprintf(stderr, "bsecret: %s", errorText(e.code));
    if (e.code == Errc::System || e.code == Errc::PinRefused)
        std::fprintf(stderr, " (%ld)", e.detail);
    std::fputc('\n', stderr);
    return 1;
}

std::string hex(ByteView b)
{
    static constexpr char kDigits[] = "0123456789abcdef";
    std::string s;
    for (uint8_t v : b) {
        s.push_back(kDigits[v >> 4]);
        s.push_back(kDigits[v & 15]);
    }
    return s;
}

std::optional<SecretId> parseId(std::string_view text)
{
    SecretId id{};
    if (text.size() != 2 * id.size())
        return std::nullopt;
    for (size_t i = 0; i < id.size(); ++i) {
        unsigned v = 0;
        if (std::sscanf(std::string(text.substr(2 * i, 2)).c_str(), "%2x", &v) != 1)
            return std::nullopt;
        id[i] = static_cast<uint8_t>(v);
    }
    return id;
}

// stdin into the SecureArena, at most kMaxValue bytes.
Result<SecureBuffer> readStdin()
{
    auto buf = secureArena().allocate(kMaxValue + 1);
    if (!buf)
        return buf;
    size_t n = 0;
    for (;;) {
        const ssize_t got = read(STDIN_FILENO, buf->data() + n, buf->size() - n);
        if (got < 0)
            return fail(Errc::System, errno);
        if (got == 0)
            break;
        n += static_cast<size_t>(got);
        if (n > kMaxValue)
            return fail(Errc::TooLarge);
    }
    buf->shrink(n);
    return buf;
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

// Options and NAME=VALUE attributes after the command.
struct Args
{
    std::vector<std::string_view> words;
    Attributes attributes;
    std::string_view collection = "default";
    std::string_view contentType = "text/plain";
    bool replace = false;
    EnrolRequest enrol;
    bool ok = true;
};

Args parse(int argc, char **argv)
{
    Args a;
    const bool labelFirst = std::string_view(argv[1]) == "store"; // store LABEL [NAME=VALUE]...
    for (int i = 2; i < argc; ++i) {
        const std::string_view arg = argv[i];
        auto value = [&]() -> std::string_view {
            if (i + 1 < argc)
                return argv[++i];
            a.ok = false;
            return {};
        };
        if (arg == "--replace") {
            a.replace = true;
        } else if (arg == "--collection") {
            a.collection = value();
        } else if (arg == "--type") {
            a.contentType = value();
        } else if (arg == "--tpm") {
            a.enrol.recipients.push_back({ kCustodyTpm, 0, {} });
        } else if (arg == "--passphrase") {
            a.enrol.recipients.push_back({ kCustodyPassphrase, 0, {} });
        } else if (arg == "--recovery") {
            a.enrol.recipients.push_back({ kCustodyRecovery, 0, {} });
        } else if (arg == "--card") {
            const std::string_view spec = value();
            const size_t colon = spec.find(':');
            unsigned slot = 0;
            if (std::sscanf(std::string(spec.substr(0, colon)).c_str(), "%x", &slot) != 1 || slot > 0xff)
                a.ok = false;
            a.enrol.recipients.push_back(
                    { kCustodyPiv, static_cast<uint8_t>(slot),
                      colon == std::string_view::npos ? std::string_view{} : spec.substr(colon + 1) });
        } else if (arg.starts_with("--")) {
            a.ok = false;
        } else if (const size_t eq = arg.find('='); eq != std::string_view::npos && (!labelFirst || !a.words.empty())) {
            a.attributes.push_back({ arg.substr(0, eq), arg.substr(eq + 1) });
        } else {
            a.words.push_back(arg);
        }
    }
    return a;
}

int run(const std::string_view command, const Args &a)
{
    auto client = cli::Client::connect();
    if (!client) {
        std::fputs("bsecret: no B.Secret service in this session ($XDG_RUNTIME_DIR/bsecret/socket)\n", stderr);
        return 1;
    }
    auto call = [&](const Request &r) { return (*client)->call(r); };
    auto checked = [&](const Result<DecodedReply> &r) -> std::optional<int> {
        if (!r)
            return failed(r.error());
        if (r->status)
            return failed(*r->status);
        return std::nullopt;
    };

    if (command == "status") {
        const auto r = call(StatusRequest{});
        if (auto e = checked(r))
            return *e;
        const auto &s = std::get<StatusReply>(r->body);
        std::printf("%s\ncustodies:", s.locked ? "locked" : "unlocked");
        // As enrol takes them: a card as card:SLOT[:LABEL], the slot in hex.
        for (const CustodyInfo &c : s.custodies) {
            std::printf(" %.*s", static_cast<int>(custodyName(c.type).size()), custodyName(c.type).data());
            if (c.type == kCustodyPiv)
                std::printf(":%02x%s%.*s", c.slot, c.label.empty() ? "" : ":", static_cast<int>(c.label.size()),
                            c.label.data());
        }
        std::puts(s.custodies.empty() ? " none (no vault yet: bsecret enrol)" : "");
        if (!s.custodies.empty())
            std::printf("single sign-on: %s\n", s.sso ? "on" : "off");
        return 0;
    }
    if (command == "enrol") {
        if (a.enrol.recipients.empty() || !a.words.empty())
            return usage();
        const auto r = call(a.enrol);
        return checked(r).value_or(0);
    }
    if (command == "store") {
        if (a.words.size() != 1)
            return usage();
        auto value = readStdin();
        if (!value)
            return failed(value.error());
        const auto r =
                call(StoreRequest{ a.replace, a.collection, a.words[0], a.attributes, a.contentType, value->span() });
        if (auto e = checked(r))
            return *e;
        std::puts(hex(std::get<StoreReply>(r->body).id).c_str());
        return 0;
    }
    if (command == "search") {
        if (!a.words.empty())
            return usage();
        const auto r =
                call(SearchRequest{ a.collection == "default" ? std::string_view{} : a.collection, a.attributes });
        if (auto e = checked(r))
            return *e;
        for (const ItemInfo &i : std::get<SearchReply>(r->body).items) {
            std::printf("%s\t%.*s\t%.*s\t", hex(i.id).c_str(), static_cast<int>(i.collection.size()),
                        i.collection.data(), static_cast<int>(i.label.size()), i.label.data());
            for (size_t k = 0; k < i.attributes.size(); ++k) {
                const Attribute &at = i.attributes[k];
                std::printf("%s%.*s=%.*s", k ? "," : "", static_cast<int>(at.name.size()), at.name.data(),
                            static_cast<int>(at.value.size()), at.value.data());
            }
            std::putchar('\n');
        }
        return 0;
    }
    if (command == "lock")
        return checked(call(LockRequest{})).value_or(0);
    if (command == "sso") {
        if (a.words.size() != 1 || (a.words[0] != "on" && a.words[0] != "off"))
            return usage();
        return checked(call(SsoRequest{ a.words[0] == "on" })).value_or(0);
    }

    // The rest name an entry.
    if (a.words.empty())
        return usage();
    const auto id = parseId(a.words[0]);
    if (!id)
        return usage();
    if (command == "get" && a.words.size() == 1) {
        const auto r = call(GetRequest{ *id });
        if (auto e = checked(r))
            return *e;
        return writeAll(std::get<GetReply>(r->body).value) ? 0 : 1;
    }
    if (command == "delete" && a.words.size() == 1)
        return checked(call(DeleteRequest{ *id })).value_or(0);
    if (command == "hmac" && a.words.size() == 1) {
        auto data = readStdin();
        if (!data)
            return failed(data.error());
        const auto r = call(HmacRequest{ *id, data->span() });
        if (auto e = checked(r))
            return *e;
        std::puts(hex(std::get<HmacReply>(r->body).mac).c_str());
        return 0;
    }
    if (command == "derive" && (a.words.size() == 2 || a.words.size() == 3)) {
        const int length = std::atoi(std::string(a.words[1]).c_str());
        if (length < 1 || length > static_cast<int>(kMaxDerived))
            return usage();
        const std::string_view info = a.words.size() == 3 ? a.words[2] : std::string_view{};
        const auto r = call(DeriveRequest{ *id, view(info), static_cast<uint8_t>(length) });
        if (auto e = checked(r))
            return *e;
        std::puts(hex(std::get<DeriveReply>(r->body).key).c_str());
        return 0;
    }
    return usage();
}

} // namespace

int main(int argc, char **argv)
{
    if (argc < 2)
        return usage();
    const std::string_view command = argv[1];
    if (command == "-h" || command == "--help") {
        std::fputs(kUsage, stdout);
        return 0;
    }
    const Args args = parse(argc, argv);
    if (!args.ok)
        return usage();
    secureArena(); // values pass through here: fail closed like the core
    return run(command, args);
}
