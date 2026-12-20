// SPDX-License-Identifier: GPL-3.0-or-later
// B.Secret's SSH agent, the pieces without a process (handoff 05, B): the agent protocol codec, SSH key and
// signature blobs, the userauth request ssh asks to sign, the card's DER signature in SSH's form (checked
// against a signature the test card made, tests/apdu/slot9a-p384-sign.txt), base64, the destination ssh's
// command line names (cases measured with OpenSSH 10.6's ssh -G) and known_hosts lines.
#include "Hex.hpp"
#include "Transcript.hpp"
#include "crypto/Crypto.hpp"
#include "proto/SshAgent.hpp"

#include <doctest/doctest.h>

#include <cstdlib>

using namespace bsecret;
using namespace bsecret::proto::ssh;
using bsecret::test::hex;

namespace {

Bytes copy(ByteView b)
{
    return { b.begin(), b.end() };
}

// SSH wire helpers for building messages by hand.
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
Bytes sshString(ByteView s)
{
    Bytes b;
    putString(b, s);
    return b;
}

Bytes ed25519Blob(ByteView key)
{
    Bytes b;
    putString(b, "ssh-ed25519");
    putString(b, key);
    return b;
}

Bytes userAuth(ByteView sessionId, std::string_view user, std::string_view method, ByteView key, ByteView hostKey = {})
{
    Bytes b;
    putString(b, sessionId);
    b.push_back(50);
    putString(b, user);
    putString(b, "ssh-connection");
    putString(b, method);
    b.push_back(1);
    putString(b, "ecdsa-sha2-nistp384");
    putString(b, key);
    if (!hostKey.empty())
        putString(b, hostKey);
    return b;
}

std::optional<Destination> dest(std::initializer_list<const char *> args)
{
    std::vector<std::string> argv{ "ssh" };
    for (const char *a : args)
        argv.emplace_back(a);
    return sshDestination(argv);
}

std::string name(std::initializer_list<const char *> args)
{
    const auto d = dest(args);
    return d ? knownHostsName(*d) : std::string("-");
}

} // namespace

TEST_CASE("Agent requests: identities, sign, session-bind; everything else unsupported; malformed refused")
{
    CHECK(std::holds_alternative<RequestIdentities>(*decodeAgentRequest(hex("0b"))));
    Bytes sign{ kSignRequest };
    putString(sign, "key");
    putString(sign, "data");
    put32(sign, 2);
    const auto s = decodeAgentRequest(sign);
    REQUIRE(s);
    const auto &r = std::get<SignRequest>(*s);
    CHECK(text(r.key) == "key");
    CHECK(text(r.data) == "data");
    CHECK(r.flags == 2);
    for (size_t n = 1; n < sign.size(); ++n)
        CHECK_FALSE(decodeAgentRequest(ByteView(sign).first(n)));
    Bytes longer = sign;
    longer.push_back(0);
    CHECK_FALSE(decodeAgentRequest(longer));

    Bytes bind{ kExtension };
    putString(bind, "session-bind@openssh.com");
    putString(bind, "hostkey");
    putString(bind, Bytes(32, 7));
    putString(bind, "signature");
    bind.push_back(0);
    const auto b = decodeAgentRequest(bind);
    REQUIRE(b);
    const auto &sb = std::get<SessionBind>(*b);
    CHECK(text(sb.hostKey) == "hostkey");
    CHECK(sb.sessionId.size() == 32);
    CHECK(text(sb.signature) == "signature");
    CHECK_FALSE(sb.forwarding);
    bind.back() = 1;
    CHECK(std::get<SessionBind>(*decodeAgentRequest(bind)).forwarding);
    bind.back() = 2;
    CHECK_FALSE(decodeAgentRequest(bind));
    bind.pop_back();
    CHECK_FALSE(decodeAgentRequest(bind)); // no forwarding byte

    Bytes other{ kExtension };
    putString(other, "query");
    CHECK(std::get<Unsupported>(*decodeAgentRequest(other)).type == kExtension);
    CHECK(std::get<Unsupported>(*decodeAgentRequest(hex("11 00000001 41"))).type == 17); // ADD_IDENTITY
    CHECK(std::get<Unsupported>(*decodeAgentRequest(hex("16"))).type == 22); // LOCK
    CHECK_FALSE(decodeAgentRequest({}));
    CHECK_FALSE(decodeAgentRequest(Bytes(kMaxAgentMessage + 1, 11)));
}

TEST_CASE("Agent replies: length-framed identities, signature and status")
{
    CHECK(encodeStatus(kFailure) == hex("00000001 05"));
    CHECK(encodeStatus(kSuccess) == hex("00000001 06"));
    CHECK(encodeSignResponse(view("ab")) == hex("00000007 0e 00000002 6162"));
    CHECK(encodeIdentities({}) == hex("00000005 0c 00000000"));
    CHECK(encodeIdentities({ { view("k"), "c" } }) == hex("0000000f 0c 00000001 00000001 6b 00000001 63"));
}

TEST_CASE("Public keys and signatures: the types a host key may have")
{
    const Bytes ed = ed25519Blob(Bytes(32, 1));
    const auto e = parsePublicKey(ed);
    REQUIRE(e);
    CHECK(e->type == PublicKey::Type::Ed25519);
    CHECK_FALSE(parsePublicKey(ed25519Blob(Bytes(31, 1))));
    Bytes p384;
    putString(p384, "ecdsa-sha2-nistp384");
    putString(p384, "nistp384");
    putString(p384, Bytes(97, 4));
    CHECK(parsePublicKey(p384)->type == PublicKey::Type::EcdsaP384);
    CHECK(p384KeyBlob(Bytes(97, 4)) == p384);
    Bytes mismatch;
    putString(mismatch, "ecdsa-sha2-nistp384");
    putString(mismatch, "nistp256");
    putString(mismatch, Bytes(65, 4));
    CHECK_FALSE(parsePublicKey(mismatch));
    Bytes rsa;
    putString(rsa, "ssh-rsa");
    putString(rsa, hex("010001"));
    putString(rsa, hex("00c0ffee"));
    const auto k = parsePublicKey(rsa);
    REQUIRE(k);
    CHECK(copy(k->n) == hex("c0ffee")); // the mpint's leading zero dropped
    Bytes negative;
    putString(negative, "ssh-rsa");
    putString(negative, hex("010001"));
    putString(negative, hex("c0ffee"));
    CHECK_FALSE(parsePublicKey(negative));
    Bytes dss;
    putString(dss, "ssh-dss");
    CHECK_FALSE(parsePublicKey(dss));
    Bytes trailing = ed;
    trailing.push_back(0);
    CHECK_FALSE(parsePublicKey(trailing));

    Bytes rs;
    putString(rs, hex("00ff"));
    putString(rs, hex("01"));
    Bytes sig;
    putString(sig, "ecdsa-sha2-nistp256");
    putString(sig, rs);
    const auto parsed = parseSignature(sig);
    REQUIRE(parsed);
    CHECK(copy(parsed->r) == hex("ff"));
    CHECK(copy(parsed->s) == hex("01"));
    Bytes ok;
    putString(ok, "ssh-ed25519");
    putString(ok, Bytes(64, 9));
    CHECK(parseSignature(ok)->payload.size() == 64);
    Bytes noS;
    putString(noS, "ecdsa-sha2-nistp256");
    putString(noS, sshString(hex("01")));
    CHECK_FALSE(parseSignature(noS));
}

TEST_CASE("The userauth request ssh asks to sign: publickey and the hostbound method")
{
    const Bytes sid(32, 3), key{ 'K' }, host = ed25519Blob(Bytes(32, 5));
    const Bytes plainData = userAuth(sid, "bogdan", "publickey", key); // results are views: keep the data
    const auto plain = parseUserAuth(plainData);
    REQUIRE(plain);
    CHECK(copy(plain->sessionId) == sid);
    CHECK(plain->user == "bogdan");
    CHECK(plain->service == "ssh-connection");
    CHECK(copy(plain->key) == key);
    CHECK(plain->hostKey.empty());
    const Bytes boundData = userAuth(sid, "u", "publickey-hostbound-v00@openssh.com", key, host);
    const auto bound = parseUserAuth(boundData);
    REQUIRE(bound);
    CHECK(copy(bound->hostKey) == host);
    CHECK_FALSE(parseUserAuth(userAuth(sid, "u", "publickey-hostbound-v00@openssh.com", key))); // no host key
    CHECK_FALSE(parseUserAuth(userAuth(sid, "u", "password", key)));
    CHECK_FALSE(parseUserAuth(userAuth(sid, "u", "publickey", key, host))); // trailing bytes
    Bytes query = userAuth(sid, "u", "publickey", key);
    query[4 + 32 + 1 + 4 + 1 + 4 + 14 + 4 + 9] = 0; // "has signature" = 0: a query, nothing to sign
    CHECK_FALSE(parseUserAuth(query));
    Bytes notAuth = userAuth(sid, "u", "publickey", key);
    notAuth[4 + 32] = 51;
    CHECK_FALSE(parseUserAuth(notAuth));
    // SSHSIG (ssh-keygen -Y sign) is not a login.
    CHECK_FALSE(parseUserAuth(hex("5353485349470000000101")));
}

TEST_CASE("The card's DER signature in SSH's form; one the test card made verifies on the host")
{
    // BSECRET_TEST_DATA: the recordings when the test runs outside the build tree (tools/blade-test.sh).
    const char *dir = std::getenv("BSECRET_TEST_DATA");
    const auto t = test::parseTranscript(
            test::readFile(std::string(dir ? dir : BSECRET_TEST_DATA_DIR) + "/slot9a-p384-sign.txt"));
    REQUIRE(t.values.contains("signature"));
    const Bytes &point = t.values.at("point"), &message = t.values.at("message"), &der = t.values.at("signature");
    const auto blob = p384SignatureBlob(der);
    REQUIRE(blob);
    const auto sig = parseSignature(*blob);
    REQUIRE(sig);
    CHECK(sig->algorithm == "ecdsa-sha2-nistp384");
    CHECK(crypto::ecdsaVerify(crypto::Curve::P384, point, message, sig->r, sig->s));
    Bytes other = message;
    other[0] ^= 1;
    CHECK_FALSE(crypto::ecdsaVerify(crypto::Curve::P384, point, other, sig->r, sig->s));

    // Integers: leading zeros dropped, the mpint's own added back for a high bit.
    const auto small = p384SignatureBlob(hex("3008 0202 0080 0202 0001"));
    REQUIRE(small);
    Bytes payload;
    putString(payload, hex("0080"));
    putString(payload, hex("01"));
    Bytes expected;
    putString(expected, "ecdsa-sha2-nistp384");
    putString(expected, payload);
    CHECK(*small == expected);
    CHECK(p384SignatureBlob(hex("3081 06 020101 020101"))); // a long-form length
    CHECK_FALSE(p384SignatureBlob(hex("3006 020101 020101 00"))); // trailing
    CHECK_FALSE(p384SignatureBlob(hex("3006 020181 020101"))); // negative
    CHECK_FALSE(p384SignatureBlob(hex("3003 020101"))); // one integer
    CHECK_FALSE(p384SignatureBlob(hex("3008 02020000 02020001"))); // r = 0 (found by bsecret-fuzz-ssh)
    CHECK_FALSE(p384SignatureBlob(hex("3006 020101 020100"))); // s = 0
    CHECK_FALSE(p384SignatureBlob(hex("3105 020101 020101")));
    CHECK_FALSE(p384SignatureBlob(hex("3082 0006 020101 020101"))); // longer than this signature can be
    Bytes tooBig = hex("3036 0231 01");
    tooBig.resize(tooBig.size() + 48, 1);
    tooBig.insert(tooBig.end(), { 2, 1, 1 });
    CHECK_FALSE(p384SignatureBlob(tooBig)); // r of 49 bytes
}

TEST_CASE("base64 both ways (RFC 4648 vectors)")
{
    const char *vectors[][2] = { { "", "" },
                                 { "f", "Zg==" },
                                 { "fo", "Zm8=" },
                                 { "foo", "Zm9v" },
                                 { "foob", "Zm9vYg==" },
                                 { "fooba", "Zm9vYmE=" },
                                 { "foobar", "Zm9vYmFy" } };
    for (const auto &v : vectors) {
        CHECK(base64(view(v[0])) == v[1]);
        const auto back = unbase64(v[1]);
        REQUIRE(back);
        CHECK(text(*back) == v[0]);
    }
    CHECK(base64(view("f"), false) == "Zg");
    CHECK(text(*unbase64("Zg")) == "f");
    CHECK_FALSE(unbase64("Zg=a"));
    CHECK_FALSE(unbase64("Zh==")); // leftover bits
    CHECK_FALSE(unbase64("Z"));
    CHECK_FALSE(unbase64("Zm9v!"));
    CHECK_FALSE(unbase64("Zg==="));
}

TEST_CASE("The destination ssh's command line names, as OpenSSH 10.6 takes it")
{
    // Each measured with ssh -G -F /dev/null.
    CHECK(name({ "Foo.EXAMPLE" }) == "foo.example");
    CHECK(name({ "-o", "HostName=Bar.EXAMPLE", "-p", "2222", "x" }) == "[bar.example]:2222");
    CHECK(name({ "ssh://u@Host.X:2200" }) == "[host.x]:2200");
    CHECK(name({ "ssh://[fe80::1]:2200" }) == "-");
    CHECK(name({ "u@[::1]" }) == "-");
    CHECK(name({ "::1" }) == "::1");
    CHECK(name({ "ssh://h" }) == "h");
    CHECK(name({ "-p", "1", "-p", "2", "h" }) == "[h]:1");
    CHECK(name({ "-o", "Port=5", "-o", "Port=6", "h" }) == "[h]:5");
    CHECK(name({ "-p", "7", "-o", "Port=8", "h" }) == "[h]:7");
    CHECK(name({ "-o", "Port=8", "-p", "7", "h" }) == "[h]:8");
    CHECK(name({ "-o", "HostName=a", "-o", "HostName=b", "h" }) == "a");
    CHECK(name({ "-oPort=9", "-vp10", "h" }) == "[h]:9");
    CHECK(name({ "-o", "port 11", "h" }) == "[h]:11");
    CHECK(name({ "-o", "Hostname = C.d", "h" }) == "c.d");
    CHECK(name({ "ssh://h:12", "-p", "13" }) == "[h]:12");
    CHECK(name({ "-p", "13", "ssh://h:12" }) == "[h]:13");
    CHECK(name({ "-o", "Port=14", "ssh://h:12" }) == "[h]:14");
    CHECK(name({ "-o", "HostName=%h.x", "Y" }) == "y.x");
    CHECK(name({ "--", "h" }) == "h");
    CHECK(name({ "h", "-p", "15" }) == "[h]:15");
    CHECK(name({ "h", "ls", "-p", "3" }) == "h"); // the command's -p
    CHECK(name({ "--", "h", "-p", "5" }) == "h");
    CHECK(name({ "-l", "u", "-i", "k", "h" }) == "h");
    CHECK(name({ "-Z", "-1", "h" }) == "h");
    CHECK(name({ "-W", "x:1", "h" }) == "h");
    CHECK(name({ "h", "-o", "Port=3", "x" }) == "[h]:3");
    CHECK(name({ "-o", "HostName=%r", "h" }) == "-"); // ssh refuses it too
    CHECK(name({ "-p" }) == "-");
    // Not followed: no destination, a HostKeyAlias, a port that is not one, a name with odd characters.
    CHECK(name({}) == "-");
    CHECK(name({ "-v" }) == "-");
    CHECK(name({ "-o", "HostKeyAlias=x", "h" }) == "-");
    CHECK(name({ "-p", "0", "h" }) == "-");
    CHECK(name({ "-p", "65536", "h" }) == "-");
    CHECK(name({ "h;rm" }) == "-");
    CHECK(name({ "h\nx" }) == "-");
    CHECK(knownHostsName({ "h", 22 }) == "h");
}

TEST_CASE("known_hosts: the host-name fields of the lines that carry the host key")
{
    const Bytes key = ed25519Blob(Bytes(32, 1)), other = ed25519Blob(Bytes(32, 2));
    const std::string k = base64(key), o = base64(other);
    const std::string file = "# a comment\n"
                             "\n"
                             "plain,10.0.0.1 ssh-ed25519 "
            + k
            + " comment\n"
              "@cert-authority *.x ssh-ed25519 "
            + k
            + "\n"
              "@revoked bad ssh-ed25519 "
            + k
            + "\n"
              "elsewhere ssh-ed25519 "
            + o
            + "\n"
              "|1|c2FsdA==|aGFzaA== ssh-ed25519 "
            + k
            + "\r\n"
              "  indented\tssh-ed25519\t"
            + k
            + "\n"
              "broken ssh-ed25519 !!!\n"
              "nokey ssh-ed25519\n"
            + std::string(100, 'l') + " ssh-ed25519 " + k
            + "\n"
              "last ssh-ed25519 "
            + k;
    const auto fields = knownHostsFor(file, key, 8, 64);
    REQUIRE(fields.size() == 4);
    CHECK(fields[0] == "plain,10.0.0.1");
    CHECK(fields[1] == "|1|c2FsdA==|aGFzaA==");
    CHECK(fields[2] == "indented");
    CHECK(fields[3] == "last");
    CHECK(knownHostsFor(file, key, 2, 64).size() == 2);
    CHECK(knownHostsFor(file, Bytes(3, 3), 8, 64).empty());
    CHECK(knownHostsFor("", key, 8, 64).empty());
}
