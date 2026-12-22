// SPDX-License-Identifier: GPL-3.0-or-later
// Writes the seed corpus for bsecret-fuzz-vault into DIR: a vault file with one recipient of each
// v1 kind the codec parses (plus an unknown non-critical one; the TPM one is shaped like a sealed
// object's TSS blobs, without a TPM) and three secrets, written with the
// fuzzer's fixed master; and an index plaintext. Into PROTO_DIR: one message of each kind for
// bsecret-fuzz-proto. Into PIV_DIR, if given: the card responses of TRANSCRIPT (a recorded session,
// tests/apdu/), each as u16 big-endian length || bytes, for bsecret-fuzz-piv. Into PINENTRY_DIR: gpg-agent's
// conversations, for bsecret-fuzz-pinentry. Into SSH_DIR: one input per parser of bsecret-fuzz-ssh.
#include "custody/Passphrase.hpp"
#include "custody/Recovery.hpp"
#include "proto/CoreChannel.hpp"
#include "proto/Native.hpp"
#include "proto/Prompt.hpp"
#include "proto/SshAgent.hpp"
#include "vault/Vault.hpp"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>

using namespace bsecret;
using namespace bsecret::vault;

namespace {

bool save(const std::string &path, ByteView bytes)
{
    FILE *f = std::fopen(path.c_str(), "wb");
    const bool ok = f && std::fwrite(bytes.data(), 1, bytes.size(), f) == bytes.size();
    return f && std::fclose(f) == 0 && ok;
}

Entry meta(std::string_view owner, std::string label, size_t attributes)
{
    Entry e;
    e.owner.assign(owner.begin(), owner.end());
    e.collection = "default";
    e.label = std::move(label);
    for (size_t i = 0; i < attributes; ++i)
        e.attributes.push_back({ "name" + std::to_string(i), "value" });
    e.contentType = "text/plain";
    return e;
}

// One message of each kind, as the protocols send them.
bool protoSeeds(const std::string &dir)
{
    using namespace bsecret::proto;
    static uint8_t buf[kMaxCoreMessage];
    const SecretId id{ 1, 2, 3 };
    const Attributes attrs = { { "service", "ssh" }, { "user", "bogdan" } };
    const ItemInfo item{ id, "login", "key", attrs, "text/plain", 1, 2 };
    std::vector<Bytes> seeds;
    auto add = [&](const Result<ByteView> &m) {
        if (m)
            seeds.emplace_back(m->begin(), m->end());
        return m.has_value();
    };
    bool ok = true;
    for (const Request &r : std::initializer_list<Request>{
                 StatusRequest{}, StoreRequest{ true, "login", "key", attrs, "text/plain", view("value") },
                 SearchRequest{ "login", attrs }, GetRequest{ id }, DeleteRequest{ id },
                 HmacRequest{ id, view("data") }, DeriveRequest{ id, view("info"), 32 }, LockRequest{} })
        ok &= add(encodeRequest(buf, 1, r));
    ok &= add(encodeReply(buf, Op::Status, 1, StatusReply{ false, { { 2, 0x83, "card" }, { 3, 0, {} } } }));
    ok &= add(encodeReply(buf, Op::Store, 1, StoreReply{ id }));
    ok &= add(encodeReply(buf, Op::Search, 1, SearchReply{ { item, item } }));
    ok &= add(encodeReply(buf, Op::Get, 1, GetReply{ view("value") }));
    ok &= add(encodeReply(buf, Op::Delete, 1, EmptyReply{}));
    ok &= add(encodeError(buf, Op::Get, 1, { Errc::PinRefused, 4 }));
    const Bytes request = seeds[3]; // the Get request
    const Bytes owner = { 'e', 'x', 'e', ':', '/', 'b' };
    ok &= add(encodeForward(buf, { 7, { owner, "/b", 100, 1000, 5191 }, request }));
    ok &= add(encodeBack(buf, { 7, seeds[11] })); // the Get reply
    ok &= add(encodePrompt(buf, 2, UnlockPrompt{ 1, "card", 5 }));
    ok &= add(encodePrompt(buf, 3, ConsentPrompt{ "/usr/bin/b", "key", 4 }));
    ok &= add(encodePrompt(buf, 0, StateNote{ true }));
    ok &= add(encodeAnswer(buf, kUnlockPrompt, 2, UnlockAnswer{ false, view("123456") }));
    ok &= add(encodeAnswer(buf, kConsentPrompt, 3, Consent::AllowOnce));
    ok &= add(encodeRequest(buf, 1, EnrolRequest{ { { kCustodyPiv, 0x82, "card" }, { kCustodyRecovery, 0, {} } } }));
    ok &= add(encodePrompt(buf, 4, ConfirmEnrolPrompt{ "/usr/bin/bsecret", { { 1, "card" }, { 5, "" } } }));
    ok &= add(encodePrompt(buf, 5, NewSecretPrompt{ 4 }));
    ok &= add(encodePrompt(buf, 6, ShowSecretPrompt{ 5, "AAAQ-EAYE-AUDA-OCAJ-BIFQ-YDIO-B4" }));
    // The Secret Service shim's ops.
    ok &= add(encodeRequest(buf, 1, ItemRequest{ id }));
    ok &= add(encodeRequest(buf, 1,
                            UpdateRequest{ id, kUpdateLabel | kUpdateAttributes | kUpdateValue, "key", attrs,
                                           "text/plain", view("value") }));
    ok &= add(encodeRequest(buf, 1, UpdateRequest{ id, kUpdateValue, {}, {}, "text/plain", view("value") }));
    ok &= add(encodeRequest(buf, 1, UnlockRequest{}));
    ok &= add(encodeReply(buf, Op::Item, 1, ItemReply{ item }));
    // Ask (askpass, pinentry) and the peer's ancestry.
    ok &= add(encodeRequest(buf, 1,
                            AskRequest{ AskKind::NewSecret, "title", "Enter a passphrase", "Passphrase:", "OK",
                                        "Cancel", "process 1 (uid 1000) on host" }));
    ok &= add(encodeReply(buf, Op::Ask, 1, AskReply{ true, view("secret") }));
    ok &= add(encodeReply(buf, Op::Ask, 1, AskReply{ false, {} }));
    const AskPrompt ask{ "/usr/bin/bsecret-askpass",
                         "/usr/bin/ssh-add",
                         "ssh-add",
                         "",
                         "gpg-agent",
                         "process 1",
                         AskKind::Secret,
                         "t",
                         "Enter passphrase for key:",
                         "P:",
                         "OK",
                         "No" };
    ok &= add(encodePrompt(buf, 7, ask));
    ok &= add(encodeAnswer(buf, kAskPrompt, 7, UnlockAnswer{ false, {} }));
    {
        static uint8_t inner[kMaxMessage];
        auto status = encodeRequest(inner, 1, StatusRequest{});
        const Bytes innerBytes = status ? Bytes(status->begin(), status->end()) : Bytes{};
        const Bytes owner2 = { 'e', 'x', 'e', ':', '/', 'a' };
        ok &= add(encodeForward(
                buf, { 8, { owner2, "/a", 1, 1000, 2, { "/usr/bin/ssh", "ssh" }, { "", "bash" } }, innerBytes }));
    }
    ok &= add(encodeAnswer(buf, kNewSecretPrompt, 5, UnlockAnswer{ false, view("passphrase") }));
    ok &= add(encodeAnswer(buf, kShowSecretPrompt, 6, Consent::AllowOnce));
    ok &= add(encodeAnswerError(buf, kUnlockPrompt, 2, { Errc::Policy }));
    {
        SshSignRequest sign;
        const Bytes key(136, 'k'), data(323, 'd'), host(51, 'h'), sid(32, 's'), sig(83, 'g');
        sign.key = key;
        sign.data = data;
        sign.hostKey = host;
        sign.sessionId = sid;
        sign.bindSignature = sig;
        sign.destination = "[127.0.0.1]:2222";
        sign.knownHosts = { "|1|c2FsdA==|aGFzaA==", "blade,192.168.0.25" };
        ok &= add(encodeRequest(buf, 1, sign));
        ok &= add(encodeRequest(buf, 1, SshIdentitiesRequest{}));
        ok &= add(encodeReply(buf, Op::SshIdentities, 1, SshIdentitiesReply{ { { key, "PIV AUTH" } } }));
        ok &= add(encodeReply(buf, Op::SshSign, 1, SshSignReply{ sig }));
        ok &= add(encodePrompt(buf, 8,
                               SshSignPrompt{ "/usr/bin/ssh", "/usr/bin/bash", "bash", "bogdan", "blade", "SHA256:abc",
                                              "PIV AUTH", true, 5, true }));
        ok &= add(encodeAnswer(buf, kSshSignPrompt, 8, SshAnswer{ Consent::AllowUntilLock, view("123456") }));
    }
    // Single sign-on: the switch, the Status flag, the peer's check, B.QS's launch record, "always".
    ok &= add(encodeRequest(buf, 1, SsoRequest{ true }));
    ok &= add(encodeReply(buf, Op::Sso, 1, EmptyReply{}));
    ok &= add(encodeReply(buf, Op::Status, 1, StatusReply{ false, { { 2, 0x82, {} }, { 5, 0, {} } }, true }));
    {
        const Bytes launched = { 'e', 'x', 'e', ':', '/', 'u', 's', 'r', '/', 'b', 'i', 'n', '/', 'b' };
        const Bytes get = { 4, 0, 0, 0, 1, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        ok &= add(encodeForward(
                buf, { 3, { launched, "/usr/bin/b", 10, 1000, 7, {}, {}, 0x5150, identity::Clean::Yes }, get }));
    }
    ok &= add(encodePrompt(buf, 9, LaunchQuery{ 0x5150 }));
    ok &= add(encodeAnswer(buf, kLaunchQuery, 9, LaunchAnswer{ "/usr/bin/balsa" }));
    ok &= add(encodeAnswer(buf, kLaunchQuery, 9, LaunchAnswer{}));
    ok &= add(encodePrompt(buf, 10, ConfirmSsoPrompt{ "/usr/bin/bsecret" }));
    ok &= add(encodePrompt(buf, 11, ConsentPrompt{ "/usr/bin/balsa", "mail", 4, true }));
    ok &= add(encodeAnswer(buf, kConsentPrompt, 11, Consent::AllowAlways));
    // The manager (handoff 10): its four ops, their replies, and B.QS's ManagerAccess prompt.
    {
        const SecretId mid{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        const Attributes mattrs{ { "host", "example" } };
        ok &= add(encodeRequest(buf, 1, ManagerListRequest{ 0 }));
        ok &= add(encodeRequest(buf, 1, ManagerGetRequest{ mid }));
        ok &= add(encodeRequest(
                buf, 1,
                ManagerPutRequest{
                        {}, kPutAll, "exe:/usr/bin/git", "web", "token", mattrs, "text/plain", view("value") }));
        ok &= add(encodeRequest(
                buf, 1, ManagerPutRequest{ mid, kPutLabel | kPutOwner, "exe:/usr/bin/b", {}, "l", {}, {}, {} }));
        ok &= add(encodeRequest(buf, 1, ManagerChangeRequest{ ManagerAction::SetCollection, "work", { mid, mid } }));
        ok &= add(encodeRequest(buf, 1, ManagerChangeRequest{ ManagerAction::Delete, {}, { mid } }));
        const ManagerItem mitem{ "exe:/usr/bin/b", mid, "login", "mail", mattrs, "text/plain", 1, 2, 1 };
        ok &= add(encodeReply(buf, Op::ManagerList, 1, ManagerListReply{ 5, 3, 2, { mitem, mitem } }));
        ok &= add(encodeReply(buf, Op::ManagerGet, 1, GetReply{ view("value") }));
        ok &= add(encodeReply(buf, Op::ManagerPut, 1, StoreReply{ mid }));
        ok &= add(encodeReply(buf, Op::ManagerChange, 1, ManagerChangeReply{ 2 }));
        ok &= add(encodePrompt(buf, 12, ManagerAccessPrompt{ "/usr/bin/bsecret-manager" }));
        ok &= add(encodeAnswer(buf, kManagerAccessPrompt, 12, Consent::AllowOnce));
    }
    // The custodies (handoff 10, stage 2): CustodySet, CardInfo, Status's TPM flag, ConfirmCustody, RecoveryChoice.
    ok &= add(encodeRequest(buf, 1,
                            CustodySetRequest{ { { kCustodyKeep, 1, 0, {} },
                                                 { kCustodyPiv, 0, 0x84, "work" },
                                                 { kCustodyTpm, 0, 0, {} },
                                                 { kCustodyPassphrase, 0, 0, {} },
                                                 { kCustodyRecovery, 0, 0, {} } } }));
    ok &= add(encodeReply(buf, Op::CustodySet, 1, EmptyReply{}));
    ok &= add(encodeRequest(buf, 1, CardInfoRequest{}));
    ok &= add(encodeReply(
            buf, Op::CardInfo, 1,
            CardInfoReply{
                    true,
                    true,
                    5,
                    3,
                    0x03,
                    KeyDefault::Unknown,
                    { { 0x9A, 0x14, kUsedBySsh }, { 0x82, 0x11, 0 }, { 0x83, 0x14, kUsedByVault }, { 0x84, 0, 0 } } }));
    ok &= add(encodeReply(buf, Op::CardInfo, 1, CardInfoReply{}));
    ok &= add(encodeReply(buf, Op::Status, 1, StatusReply{ true, { { 4, 0, {} } }, false, true }));
    ok &= add(encodePrompt(buf, 13,
                           ConfirmCustodyPrompt{ "/usr/bin/bsecret-manager",
                                                 true,
                                                 { { CustodyChange::Kept, 2, "work" },
                                                   { CustodyChange::Added, 5, {} },
                                                   { CustodyChange::Removed, 4, {} } } }));
    ok &= add(encodeAnswer(buf, kConfirmCustodyPrompt, 13, Consent::AllowOnce));
    ok &= add(encodePrompt(buf, 14, RecoveryChoicePrompt{ true }));
    ok &= add(encodeAnswer(buf, kRecoveryChoicePrompt, 14, UnlockAnswer{ false, {} }));
    ok &= add(encodeAnswer(buf, kRecoveryChoicePrompt, 14,
                           UnlockAnswer{ false, view("ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ") }));
    // The card (handoff 10, stage 3): CardPin, CardGenerate and its point, CardSecret and its answer.
    ok &= add(encodeRequest(buf, 1, CardPinRequest{ CardAction::UnblockPin }));
    ok &= add(encodeReply(buf, Op::CardPin, 1, EmptyReply{}));
    ok &= add(encodeError(buf, Op::CardPin, 1, { Errc::PinRefused, 4 }));
    ok &= add(encodeRequest(buf, 1, CardGenerateRequest{ 0x84 }));
    CardGenerateReply generated;
    generated.point.fill(0x5a);
    generated.point[0] = 0x04;
    ok &= add(encodeReply(buf, Op::CardGenerate, 1, generated));
    ok &= add(encodePrompt(
            buf, 15, CardSecretPrompt{ "/usr/bin/bsecret-manager", CardAction::ChangePin, CardSecret::Pin, 5, 0, 0 }));
    ok &= add(encodePrompt(buf, 16,
                           CardSecretPrompt{ "/usr/bin/bsecret-manager", CardAction::Generate,
                                             CardSecret::ManagementKey, -1, 0x84, 0x03 }));
    ok &= add(encodeAnswer(buf, kCardSecretPrompt, 16,
                           UnlockAnswer{ false, view("010203040506070801020304050607080102030405060708") }));
    for (size_t i = 0; i < seeds.size() && ok; ++i)
        ok = save(dir + "/seed-" + std::to_string(i), seeds[i]);
    return ok;
}

// gpg-agent 2.4.9's conversations with a pinentry (findings/bsecret-askpass-agent-20261219/pinentry.log).
bool pinentrySeeds(const std::string &dir)
{
    static constexpr const char *kOptions =
            "OPTION no-grab\nOPTION ttytype=xterm-256color\nOPTION allow-external-password-cache\n"
            "OPTION default-ok=_OK\nOPTION default-cancel=_Cancel\nOPTION owner=625071/1000 dragon\n"
            "GETINFO flavor\nGETINFO version\nGETINFO ttyinfo\nGETINFO pid\n";
    const std::string seeds[] = {
        std::string(kOptions)
                + "SETKEYINFO --clear\nSETDESC Please enter the passphrase to%0Aprotect your new key\n"
                  "SETPROMPT Passphrase:\nSETREPEATERROR does not match - try again\nSETREPEATOK Passphrases match.\n"
                  "SETREPEAT Repeat:\nGETPIN\nBYE\n",
        std::string(kOptions)
                + "SETDESC Warning: You have entered an insecure passphrase.%0A%0A\n"
                  "SETOK Take this one anyway\nSETCANCEL Enter new passphrase\nCONFIRM\nBYE\n",
        std::string(kOptions)
                + "SETKEYINFO n/903ECD96B52194DE0EB036E165754410FF24C2DF\n"
                  "SETDESC Please enter the passphrase to unlock the OpenPGP secret key:%0A%22Probe%22%0A\n"
                  "SETPROMPT Passphrase:\nSETERROR Bad passphrase\nGETPIN\nRESET\nCONFIRM --one-button\nMESSAGE\nBYE\n",
    };
    for (size_t i = 0; i < std::size(seeds); ++i) {
        if (!save(dir + "/seed-" + std::to_string(i), Bytes(seeds[i].begin(), seeds[i].end())))
            return false;
    }
    return true;
}

// One input per parser of FuzzSsh.cpp: its selector byte, then what ssh 10.6 sends or keeps.
bool sshSeeds(const std::string &dir)
{
    auto u32 = [](Bytes &b, uint32_t v) {
        for (int shift : { 24, 16, 8, 0 })
            b.push_back(static_cast<uint8_t>(v >> shift));
    };
    auto str = [&](Bytes &b, ByteView s) {
        u32(b, static_cast<uint32_t>(s.size()));
        b.insert(b.end(), s.begin(), s.end());
    };
    Bytes hostKey, hostSig, key, data, bind{ 0, 27 }, sign{ 0, 13 };
    str(hostKey, view("ssh-ed25519"));
    str(hostKey, Bytes(32, 1));
    str(hostSig, view("ssh-ed25519"));
    str(hostSig, Bytes(64, 2));
    key = proto::ssh::p384KeyBlob(Bytes(97, 4));
    str(data, Bytes(32, 3));
    data.push_back(50);
    str(data, view("bogdan"));
    str(data, view("ssh-connection"));
    str(data, view("publickey-hostbound-v00@openssh.com"));
    data.push_back(1);
    str(data, view("ecdsa-sha2-nistp384"));
    str(data, key);
    str(data, hostKey);
    str(bind, view("session-bind@openssh.com"));
    str(bind, hostKey);
    str(bind, Bytes(32, 3));
    str(bind, hostSig);
    bind.push_back(0);
    str(sign, key);
    str(sign, data);
    u32(sign, 0);
    auto prefixed = [](uint8_t selector, ByteView b) {
        Bytes out{ selector };
        out.insert(out.end(), b.begin(), b.end());
        return out;
    };
    using namespace std::string_literals;
    const std::string argv = "-o\0HostName=%h.example\0-p\0002222\0u@Blade\0ls\0-p\0003"s; // NULs between
    const std::string knownHosts =
            "|1|c2FsdA==|aGFzaA== ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB\n"
            "@cert-authority *.x ssh-ed25519 AAAA\nplain,10.0.0.1 ssh-rsa AAAAB3Nza\n";
    const Bytes seeds[] = {
        Bytes{ 0, 11 },
        bind,
        sign,
        prefixed(1, hostKey),
        prefixed(2, hostSig),
        prefixed(3, data),
        prefixed(4, Bytes{ 0x30, 0x08, 0x02, 0x02, 0x00, 0x80, 0x02, 0x02, 0x00, 0x01 }),
        prefixed(5, view("Zm9vYmFy")),
        prefixed(6, view(argv)),
        prefixed(7, view(knownHosts)),
    };
    for (size_t i = 0; i < std::size(seeds); ++i) {
        if (!save(dir + "/seed-" + std::to_string(i), seeds[i]))
            return false;
    }
    return true;
}

// The "< hex" lines of a transcript, framed as FuzzPiv.cpp reads them.
// One seed per recorded session in the transcript's directory (tests/apdu/): its answers in order.
bool pivSeed(const std::string &dir, const std::string &transcript)
{
    bool any = false;
    for (const auto &file : std::filesystem::directory_iterator(std::filesystem::path(transcript).parent_path())) {
        if (file.path().extension() != ".txt")
            continue;
        std::ifstream in(file.path());
        Bytes out;
        for (std::string line; std::getline(in, line);) {
            if (!line.starts_with("<"))
                continue;
            const std::string hex = line.size() > 2 ? line.substr(2) : std::string();
            out.push_back(static_cast<uint8_t>(hex.size() / 2 >> 8));
            out.push_back(static_cast<uint8_t>(hex.size() / 2));
            for (size_t i = 0; i + 1 < hex.size(); i += 2)
                out.push_back(static_cast<uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
        }
        if (out.empty() || !save(dir + "/" + file.path().stem().string(), out))
            return false;
        any = true;
    }
    return any;
}

} // namespace

int main(int argc, char **argv)
{
    if (argc != 3 && argc != 5 && argc != 6 && argc != 7) {
        std::fprintf(stderr, "usage: %s VAULT_DIR PROTO_DIR [PIV_DIR TRANSCRIPT [PINENTRY_DIR [SSH_DIR]]]\n", argv[0]);
        return 2;
    }
    if (argc >= 6 && !pinentrySeeds(argv[5]))
        return 1;
    if (argc == 7 && !sshSeeds(argv[6]))
        return 1;
    const std::string dir = argv[1];
    if (!protoSeeds(argv[2]))
        return 1;
    if (argc >= 5 && !pivSeed(argv[3], argv[4]))
        return 1;
    auto master = secureArena().allocate(kMasterSize);
    auto kek = secureArena().allocate(crypto::kKeySize);
    auto recoveryKey = custody::newRecoveryKey();
    if (!master || !kek || !recoveryKey)
        return 1;
    std::fill(master->data(), master->data() + kMasterSize, uint8_t{ 0x4d });
    crypto::randomBytes(kek->span());
    const crypto::Key m = master->span().first<crypto::kKeySize>();

    Vault v = newVault();
    auto recovery = custody::recoveryRecipient(recoveryKey->span(), v.id, m);
    auto passphrase = custody::passphraseRecipient(view("seed"), { 1, 8 }, v.id, m);
    if (!recovery || !passphrase)
        return 1;
    v.recipients.push_back(std::move(*recovery));
    v.recipients.push_back(std::move(*passphrase));
    // PIV-shaped: the P-384 generator as both points (unwrappable only with kek, which is dropped).
    Bytes g = { 0x04 };
    for (const char *half :
         { "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
           "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f" }) {
        for (size_t i = 0; i < 96; i += 2)
            g.push_back(static_cast<uint8_t>(std::stoi(std::string(half + i, 2), nullptr, 16)));
    }
    const Bytes piv = pivPrefix({ 0x82, kAlgP384, g, g, view("seed card") });
    v.recipients.push_back(wrapMaster(kTypePivP384, piv, v.id, kek->span().first<crypto::kKeySize>(), m));
    // TPM-shaped: a TPM2B_PUBLIC of a sealed keyed-hash object as the TSS marshals it (big-endian:
    // size, type KEYEDHASH, nameAlg SHA-256, attributes fixedTPM|fixedParent|userWithAuth, empty
    // policy, scheme NULL, unique = 32-byte digest) and a TPM2B_PRIVATE of 158 opaque bytes.
    Bytes pub = { 0x00, 0x2e, 0x00, 0x08, 0x00, 0x0b, 0x00, 0x00, 0x00, 0x52, 0x00, 0x00, 0x00, 0x10, 0x00, 0x20 };
    pub.resize(pub.size() + 32, 0x5a);
    Bytes priv = { 0x00, 0x9e };
    priv.resize(priv.size() + 0x9e, 0x3c);
    v.recipients.push_back(
            wrapMaster(kTypeTpm, tpmPrefix({ pub, priv }), v.id, kek->span().first<crypto::kKeySize>(), m));
    v.recipients.push_back(Recipient{ 0x7777, 0, Bytes(kWrapSize + 3, 0xAB) });

    struct Seed
    {
        const char *owner;
        const char *value;
        size_t attributes;
    };
    for (const Seed &s : { Seed{ "exe:/usr/bin/a", "", 0 }, Seed{ "exe:/usr/bin/b", "x", 1 },
                           Seed{ "exe:/usr/bin/c", "a longer secret value", 3 } }) {
        if (!putSecret(v, m, meta(s.owner, "label", s.attributes), view(s.value)))
            return 1;
    }
    auto file = writeVault(v, m);
    auto index = encodeIndex(v.entries);
    if (!file || !index || !save(dir + "/vault", *file) || !save(dir + "/index", index->plain))
        return 1;
    std::printf("seeds written to %s and %s\n", dir.c_str(), argv[2]);
    return 0;
}
