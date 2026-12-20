// SPDX-License-Identifier: GPL-3.0-or-later
// The SSH agent protocol as B.Secret's agent speaks it (handoff 05, B; draft-ietf-sshm-ssh-agent and
// OpenSSH's PROTOCOL.agent): REQUEST_IDENTITIES, SIGN_REQUEST and the session-bind@openssh.com extension;
// everything else is answered FAILURE. Also the SSH wire pieces the core needs: public-key and signature
// blobs, the userauth request ssh asks to sign (RFC 4252 §7), the card's DER signature in SSH's form.
// SSH integers are big-endian. Decoders return views into the message and refuse anything that does not
// use it exactly. No crypto here (fuzz target bsecret-fuzz-proto).
#pragma once

#include "base/Bytes.hpp"
#include "base/Error.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace bsecret::proto::ssh {

constexpr size_t kMaxAgentMessage = 256 * 1024; // OpenSSH's limit for one agent message

constexpr uint8_t kFailure = 5;
constexpr uint8_t kSuccess = 6;
constexpr uint8_t kRequestIdentities = 11;
constexpr uint8_t kIdentitiesAnswer = 12;
constexpr uint8_t kSignRequest = 13;
constexpr uint8_t kSignResponse = 14;
constexpr uint8_t kExtension = 27;

struct RequestIdentities
{
};
struct SignRequest
{
    ByteView key; // the public key blob
    ByteView data;
    uint32_t flags = 0;
};
// session-bind@openssh.com: the server's host key, the session id, the server's signature over it.
struct SessionBind
{
    ByteView hostKey;
    ByteView sessionId;
    ByteView signature;
    bool forwarding = false;
};
// Anything else, answered FAILURE (another extension, add/remove/lock, ...).
struct Unsupported
{
    uint8_t type = 0;
};
using AgentRequest = std::variant<RequestIdentities, SignRequest, SessionBind, Unsupported>;

// message: the type byte and the body (the u32 length already taken off).
Result<AgentRequest> decodeAgentRequest(ByteView message);

struct Identity
{
    ByteView key;
    std::string_view comment;
};
// Replies, each with its u32 length in front, ready to write.
Bytes encodeIdentities(const std::vector<Identity> &identities);
Bytes encodeSignResponse(ByteView signature);
Bytes encodeStatus(uint8_t type); // kFailure or kSuccess

// A public key blob, for checking a session-bind.
struct PublicKey
{
    enum class Type { Ed25519, EcdsaP256, EcdsaP384, EcdsaP521, Rsa };
    Type type = Type::Ed25519;
    ByteView key; // Ed25519: 32 bytes; ECDSA: the point
    ByteView e, n; // RSA (mpints, leading zero dropped)
};
std::optional<PublicKey> parsePublicKey(ByteView blob);

// A signature blob: the algorithm and its payload; ECDSA's payload split into r and s.
struct Signature
{
    std::string_view algorithm;
    ByteView payload;
    ByteView r, s; // ECDSA only
};
std::optional<Signature> parseSignature(ByteView blob);

// The data ssh asks to sign for a publickey login: session id, user, service, method, key.
struct UserAuth
{
    ByteView sessionId;
    std::string_view user;
    std::string_view service;
    std::string_view method; // "publickey" or "publickey-hostbound-v00@openssh.com"
    ByteView key;
    ByteView hostKey; // the hostbound method's server host key; empty for "publickey"
};
std::optional<UserAuth> parseUserAuth(ByteView data);

// The blob of a P-384 public key (ecdsa-sha2-nistp384, nistp384, point).
Bytes p384KeyBlob(ByteView point);
// The card's ECDSA DER signature (SEQUENCE { INTEGER r, INTEGER s }) as an ecdsa-sha2-nistp384 blob.
std::optional<Bytes> p384SignatureBlob(ByteView der);

std::string base64(ByteView bytes, bool padding = true);
// RFC 4648 base64; padding optional. Nothing on any other character.
std::optional<Bytes> unbase64(std::string_view text);

// The host and port ssh's command line connects to (OpenSSH 10.6, measured with ssh -G): the destination
// ([user@]host or ssh://[user@]host[:port]); the first of -p, -o Port and the URI's port; the first
// -o HostName (%h expanded); options also after the destination, up to the command; lowercased. Nothing
// without a destination, with -o HostKeyAlias (known_hosts then names the alias), with a host that has
// characters no host name has, or anything this does not follow (other % tokens). ~/.ssh/config is not
// read: a Host alias there gives a name known_hosts does not confirm, and the prompt shows the fingerprint.
struct Destination
{
    std::string host;
    uint16_t port = 22;
};
std::optional<Destination> sshDestination(const std::vector<std::string> &argv);
// known_hosts' name for it: "host", or "[host]:port" for another port.
std::string knownHostsName(const Destination &d);
// The host-name fields of the lines of a known_hosts file whose key blob is hostKey; marker lines
// (@cert-authority, @revoked), comments and other keys skipped; at most max fields, each at most maxField
// bytes (longer ones skipped).
std::vector<std::string> knownHostsFor(std::string_view file, ByteView hostKey, size_t max, size_t maxField);

} // namespace bsecret::proto::ssh
