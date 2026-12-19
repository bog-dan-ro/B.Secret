// SPDX-License-Identifier: GPL-3.0-or-later
// B.Secret's SSH agent through the real programs (handoff 05, B): bsecret-core started with
// BSECRET_SSH_AGENT=1, its bsecretd serving <runtime>/bsecret/ssh-agent, this test as the agent's client.
// Nothing here may reach a card: the host's reader holds a real one. Only requests that the broker answers
// itself, or that the core refuses before it touches the card (SshCoreTests pins that order), are sent;
// signatures with a card are the core tests' (a fake card) and the blade's live test (the test card).
#include "ServiceHarness.hpp"
#include "proto/SshAgent.hpp"

#include <sodium.h>

using namespace bsecret;
using namespace bsecret::proto;
using namespace bsecret::test;
namespace ssh = bsecret::proto::ssh;

namespace {

const std::vector<std::string> kAgentOn = { "BSECRET_SSH_AGENT=1" };

void put32(Bytes &b, uint32_t v)
{
    for (int shift : { 24, 16, 8, 0 })
        b.push_back(static_cast<uint8_t>(v >> shift));
}
void putString(Bytes &b, ByteView s)
{
    put32(b, static_cast<uint32_t>(s.size()));
    b.insert(b.end(), s.begin(), s.end());
}
void putString(Bytes &b, std::string_view s)
{
    putString(b, view(s));
}
Bytes framed(const Bytes &message)
{
    Bytes out;
    putString(out, message);
    return out;
}

std::string agentPath(const Service &s)
{
    return s.root + "/run/bsecret/ssh-agent";
}

Fd connectAgent(const Service &s)
{
    REQUIRE(waitFor([&] { return access(agentPath(s).c_str(), F_OK) == 0; }));
    Fd fd(socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    agentPath(s).copy(addr.sun_path, sizeof addr.sun_path - 1);
    REQUIRE(::connect(fd.get(), reinterpret_cast<const sockaddr *>(&addr), sizeof addr) == 0);
    return fd;
}

void sendAll(const Fd &fd, const Bytes &bytes)
{
    REQUIRE(::send(fd.get(), bytes.data(), bytes.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(bytes.size()));
}

// The next agent reply (its type byte and body); empty when the agent closed the connection.
Bytes reply(const Fd &fd)
{
    auto readExactly = [&](uint8_t *p, size_t n) {
        for (size_t got = 0; got < n;) {
            const ssize_t r = recv(fd.get(), p + got, n - got, 0);
            if (r <= 0)
                return false;
            got += static_cast<size_t>(r);
        }
        return true;
    };
    uint8_t length[4];
    if (!readExactly(length, 4))
        return {};
    const size_t n = static_cast<size_t>(length[0]) << 24 | static_cast<size_t>(length[1]) << 16
            | static_cast<size_t>(length[2]) << 8 | length[3];
    Bytes body(n);
    REQUIRE(readExactly(body.data(), n));
    return body;
}

Bytes ask(const Fd &fd, const Bytes &message)
{
    sendAll(fd, framed(message));
    return reply(fd);
}

const Bytes kFailure{ ssh::kFailure };
const Bytes kSuccess{ ssh::kSuccess };

// A session-bind by an ed25519 host key over sessionId; signedId: what the host really signed.
Bytes sessionBind(const Bytes &sessionId, const Bytes &signedId, bool forwarding = false)
{
    REQUIRE(sodium_init() >= 0);
    uint8_t pk[crypto_sign_PUBLICKEYBYTES], sk[crypto_sign_SECRETKEYBYTES], sig[crypto_sign_BYTES];
    crypto_sign_keypair(pk, sk);
    crypto_sign_detached(sig, nullptr, signedId.data(), signedId.size(), sk);
    Bytes hostKey, signature, m{ ssh::kExtension };
    putString(hostKey, "ssh-ed25519");
    putString(hostKey, ByteView(pk, sizeof pk));
    putString(signature, "ssh-ed25519");
    putString(signature, ByteView(sig, sizeof sig));
    putString(m, "session-bind@openssh.com");
    putString(m, hostKey);
    putString(m, sessionId);
    putString(m, signature);
    m.push_back(forwarding ? 1 : 0);
    return m;
}

Bytes signRequest(const Bytes &sessionId)
{
    Bytes key, data, m{ ssh::kSignRequest };
    putString(key, "ecdsa-sha2-nistp384");
    putString(key, "nistp384");
    putString(key, Bytes(97, 4));
    putString(data, sessionId);
    data.push_back(50);
    putString(data, "bogdan");
    putString(data, "ssh-connection");
    putString(data, "publickey");
    data.push_back(1);
    putString(data, "ecdsa-sha2-nistp384");
    putString(data, key);
    putString(m, key);
    putString(m, data);
    put32(m, 0);
    return m;
}

} // namespace

TEST_CASE("The agent socket only when B.QS asks for it: 0600, beside the native socket")
{
    {
        Service s(true, kAgentOn);
        REQUIRE(waitFor([&] { return access(agentPath(s).c_str(), F_OK) == 0; }));
        struct stat st;
        REQUIRE(lstat(agentPath(s).c_str(), &st) == 0);
        CHECK(S_ISSOCK(st.st_mode));
        CHECK((st.st_mode & 0777) == 0600);
    }
    Service off;
    const Fd c = off.connect();
    CHECK_FALSE(off.call(c, StatusRequest{}).status); // the broker is up
    CHECK(access(agentPath(off).c_str(), F_OK) != 0);
}

TEST_CASE("FAILURE for what the agent does not serve; one session-bind; forwarding refused")
{
    Service s(true, kAgentOn);
    const Fd a = connectAgent(s);
    CHECK(ask(a, { 17, 0, 0, 0, 1, 'k' }) == kFailure); // ADD_IDENTITY
    CHECK(ask(a, { 22 }) == kFailure); // LOCK
    CHECK(ask(a, { 18 }) == kFailure); // REMOVE_IDENTITY, truncated
    Bytes query{ ssh::kExtension };
    putString(query, "query");
    CHECK(ask(a, query) == kFailure);
    CHECK(ask(a, { ssh::kSignRequest, 0, 0 }) == kFailure); // malformed
    const Bytes sid(32, 7);
    CHECK(ask(a, sessionBind(sid, sid)) == kSuccess);
    CHECK(ask(a, sessionBind(sid, sid)) == kFailure); // a second binding
    CHECK(ask(a, signRequest(sid)) == kFailure); // and the connection serves nothing more
    CHECK(ask(a, { ssh::kRequestIdentities }) == kFailure);

    const Fd b = connectAgent(s);
    CHECK(ask(b, sessionBind(sid, sid, true)) == kFailure); // agent forwarding (A5)
    CHECK(ask(b, { ssh::kRequestIdentities }) == kFailure);
    CHECK(s.bqs->seen().empty());
}

TEST_CASE("A message split across writes is handled; one over the limit closes the connection")
{
    Service s(true, kAgentOn);
    const Fd a = connectAgent(s);
    for (uint8_t byte : framed({ 22 })) {
        sendAll(a, { byte });
        usleep(1000);
    }
    CHECK(reply(a) == kFailure);
    Bytes twice = framed({ 22 });
    const Bytes second = framed({ 17 });
    twice.insert(twice.end(), second.begin(), second.end());
    sendAll(a, twice); // two in one write: two replies, in order
    CHECK(reply(a) == kFailure);
    CHECK(reply(a) == kFailure);

    const Fd b = connectAgent(s);
    Bytes huge;
    put32(huge, 64 * 1024 + 1);
    sendAll(b, huge);
    CHECK(reply(b).empty());
}

TEST_CASE("A sign request reaches the core with this client's identity; a bind that does not hold is refused")
{
    char path[] = "/tmp/bsecret-audit-XXXXXX";
    const Fd log(mkstemp(path));
    REQUIRE(log);
    unlink(path);
    const Fd saved(dup(2));
    REQUIRE(dup2(log.get(), 2) == 2);
    {
        Service s(true, kAgentOn);
        const Fd a = connectAgent(s);
        const Bytes sid(32, 7), other(32, 8);
        CHECK(ask(a, sessionBind(sid, other)) == kSuccess); // the broker keeps it; the core checks it
        CHECK(ask(a, signRequest(sid)) == kFailure);
        CHECK(s.bqs->seen().empty());
        CHECK(s.stop() == 0);
    }
    REQUIRE(dup2(saved.get(), 2) == 2);
    REQUIRE(lseek(log.get(), 0, SEEK_SET) == 0);
    std::string lines;
    char buf[4096];
    for (ssize_t n; (n = read(log.get(), buf, sizeof buf)) > 0;)
        lines.append(buf, static_cast<size_t>(n));
    CHECK(lines.find("bsecret-core: audit: ssh-sign exe=" + selfExe() + " ") != std::string::npos);
    CHECK(lines.find(" user=bogdan host=- decision=- result=policy") != std::string::npos);
}

TEST_CASE("Binds by ECDSA and RSA host keys that do not hold: refused, and the confined core lives on")
{
    // Real verification runs in the confined core (seccomp on x86_64): libcrypto's EC and RSA paths. The keys
    // are valid, the signatures false, so nothing reaches the card.
    Service s(true, kAgentOn);
    const Bytes p256 = test::hex("046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
                                 "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"); // the generator
    Bytes ecKey, ecSig, rs;
    putString(ecKey, "ecdsa-sha2-nistp256");
    putString(ecKey, "nistp256");
    putString(ecKey, p256);
    putString(rs, Bytes{ 1 });
    putString(rs, Bytes{ 1 });
    putString(ecSig, "ecdsa-sha2-nistp256");
    putString(ecSig, rs);
    Bytes n(257, 0xC3), rsaKey, rsaSig; // a 2048-bit modulus as an mpint: a zero first, its top bit is set
    n.front() = 0;
    n.back() = 0x01;
    putString(rsaKey, "ssh-rsa");
    putString(rsaKey, Bytes{ 1, 0, 1 });
    putString(rsaKey, n);
    putString(rsaSig, "rsa-sha2-256");
    putString(rsaSig, Bytes(256, 0x42));
    const Bytes sid(32, 9);
    for (const auto &[hostKey, signature] : { std::pair{ ecKey, ecSig }, std::pair{ rsaKey, rsaSig } }) {
        const Fd a = connectAgent(s);
        Bytes bind{ ssh::kExtension };
        putString(bind, "session-bind@openssh.com");
        putString(bind, hostKey);
        putString(bind, sid);
        putString(bind, signature);
        bind.push_back(0);
        CHECK(ask(a, bind) == kSuccess);
        CHECK(ask(a, signRequest(sid)) == kFailure);
    }
    const Fd c = s.connect();
    CHECK_FALSE(s.call(c, StatusRequest{}).status);
    CHECK(s.bqs->seen().empty());
    CHECK(s.stop() == 0);
}

TEST_CASE("Native clients cannot send the agent's operations: their fields are the broker's word")
{
    Service s(true, kAgentOn);
    const Fd c = s.connect();
    auto r = s.call(c, SshIdentitiesRequest{});
    REQUIRE(r.status);
    CHECK(r.status->code == Errc::Policy);
    SshSignRequest sign;
    sign.key = view("k");
    sign.data = view("d");
    sign.destination = "trusted.example";
    sign.knownHosts = { "trusted.example" };
    r = s.call(c, sign);
    REQUIRE(r.status);
    CHECK(r.status->code == Errc::Policy);
    CHECK(s.bqs->seen().empty());
}
