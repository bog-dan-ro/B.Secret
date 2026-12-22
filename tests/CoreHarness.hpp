// SPDX-License-Identifier: GPL-3.0-or-later
// Shared by the core tests and the service tests: a fake B.QS answering prompts from a script on its end
// of the prompt channel, and a vault directory with known custodies.
#pragma once

#include "TestUtil.hpp"
#include "custody/Passphrase.hpp"
#include "custody/Recovery.hpp"
#include "proto/Prompt.hpp"
#include "vault/Vault.hpp"
#include "vault/VaultFile.hpp"

#include <chrono>
#include <deque>
#include <filesystem>
#include <map>
#include <mutex>
#include <optional>
#include <sys/socket.h>
#include <thread>
#include <tuple>
#include <unistd.h>

namespace bsecret::test {

using namespace bsecret::proto;
using namespace std::chrono_literals;

inline constexpr std::string_view kPassphrase = "correct horse";

inline crypto::Key key(const SecureBuffer &b)
{
    return b.span().first<crypto::kKeySize>();
}

inline Bytes bytesOf(std::string_view s)
{
    return { s.begin(), s.end() };
}

// What the fake B.QS saw, and what it is told to answer.
struct Seen
{
    uint16_t type = 0;
    uint16_t custody = 0;
    int tries = 0;
    std::string exe, label;
    bool locked = false;
    std::vector<uint16_t> items; // ConfirmEnrol: the custodies proposed
    std::string text; // ShowSecret: what B.QS was asked to show
    // Ask: the requester and its starter as the broker found them, and the program's own text.
    std::string requester, requesterName, starter, starterName, reported;
    AskKind kind = AskKind::Secret;
    std::string title, description, prompt, ok, cancel;
    // SshSign: the account, the confirmed host name, the fingerprint, the key; whether the PIN is asked and
    // "until lock" offered (tries above).
    std::string user, host, fingerprint, key;
    bool askPin = false, untilLock = false;
    bool always = false; // Consent: "always for this program" offered
    uint64_t inode = 0; // Launch: the process asked about
    // ConfirmCustody: whether a new master is made, and each line (change, custody, label); RecoveryChoice: again.
    bool rotate = false, again = false;
    std::vector<std::tuple<CustodyChange, uint16_t, std::string>> lines;
    // CardSecret: the operation, the value asked for, the slot and the management key's algorithm (exe and tries above).
    CardAction action = CardAction::ChangePin;
    CardSecret what = CardSecret::Pin;
    uint8_t slot = 0, alg = 0;
};
struct Scripted
{
    bool cancel = false;
    std::string pin;
    std::optional<Consent> consent;
};
inline Scripted pin(std::string_view p)
{
    return { false, std::string(p), std::nullopt };
}
inline Scripted cancel()
{
    return { true, {}, std::nullopt };
}
inline Scripted consent(Consent c)
{
    return { false, {}, c };
}
// An SshSign answer: the choice, and the PIN when the prompt asks for it.
inline Scripted consent(Consent c, std::string_view pin)
{
    return { false, std::string(pin), c };
}

class FakeBqs
{
public:
    explicit FakeBqs(Fd fd) : m_fd(std::move(fd)), m_thread([this] { loop(); }) { }
    FakeBqs(const FakeBqs &) = delete;
    FakeBqs &operator=(const FakeBqs &) = delete;
    ~FakeBqs()
    {
        shutdown(m_fd.get(), SHUT_RDWR);
        m_thread.join();
    }

    void answer(std::initializer_list<Scripted> answers)
    {
        std::lock_guard lock(m_mutex);
        m_script.insert(m_script.end(), answers);
    }
    // The prompts and notes seen so far, waiting up to a second for at least n.
    std::vector<Seen> seen(size_t n = 0)
    {
        for (int i = 0; i < 100; ++i) {
            {
                std::lock_guard lock(m_mutex);
                if (m_seen.size() >= n)
                    return m_seen;
            }
            std::this_thread::sleep_for(10ms);
        }
        std::lock_guard lock(m_mutex);
        return m_seen;
    }
    size_t unanswered()
    {
        std::lock_guard lock(m_mutex);
        return m_script.size();
    }
    void clear()
    {
        std::lock_guard lock(m_mutex);
        m_seen.clear();
    }
    // As B.QS records a process it started from a system entry: Launch(inode) answers program. A Launch query
    // takes no scripted answer.
    void launched(uint64_t inode, std::string program)
    {
        std::lock_guard lock(m_mutex);
        m_launches[inode] = std::move(program);
    }

private:
    void loop()
    {
        std::vector<uint8_t> in(kMaxMessage), out(kMaxMessage);
        for (;;) {
            const ssize_t n = recv(m_fd.get(), in.data(), in.size(), 0);
            if (n <= 0)
                return;
            auto prompt = decodePrompt(ByteView(in.data(), static_cast<size_t>(n)));
            if (!prompt)
                return;
            Seen s;
            s.type = prompt->header.type;
            std::visit(
                    [&](const auto &p) {
                        using T = std::decay_t<decltype(p)>;
                        if constexpr (std::is_same_v<T, UnlockPrompt>) {
                            s.custody = p.custody;
                            s.tries = p.tries;
                            s.label = p.label;
                        } else if constexpr (std::is_same_v<T, ConsentPrompt>) {
                            s.exe = p.exe;
                            s.label = p.label;
                            s.always = p.always;
                        } else if constexpr (std::is_same_v<T, LaunchQuery>) {
                            s.inode = p.inode;
                        } else if constexpr (std::is_same_v<T, ConfirmSsoPrompt>
                                             || std::is_same_v<T, ManagerAccessPrompt>) {
                            s.exe = p.exe;
                        } else if constexpr (std::is_same_v<T, ConfirmCustodyPrompt>) {
                            s.exe = p.exe;
                            s.rotate = p.rotate;
                            for (const CustodyLine &l : p.lines)
                                s.lines.emplace_back(l.change, l.custody, std::string(l.label));
                        } else if constexpr (std::is_same_v<T, RecoveryChoicePrompt>) {
                            s.again = p.again;
                        } else if constexpr (std::is_same_v<T, CardSecretPrompt>) {
                            s.exe = p.exe;
                            s.action = p.action;
                            s.what = p.what;
                            s.tries = p.tries;
                            s.slot = p.slot;
                            s.alg = p.alg;
                        } else if constexpr (std::is_same_v<T, StateNote>) {
                            s.locked = p.locked;
                        } else if constexpr (std::is_same_v<T, ConfirmEnrolPrompt>) {
                            s.exe = p.exe;
                            for (const EnrolItem &i : p.items)
                                s.items.push_back(i.custody);
                        } else if constexpr (std::is_same_v<T, NewSecretPrompt>) {
                            s.custody = p.custody;
                        } else if constexpr (std::is_same_v<T, ShowSecretPrompt>) {
                            s.custody = p.custody;
                            s.text = p.text;
                        } else if constexpr (std::is_same_v<T, SshSignPrompt>) {
                            s.exe = p.exe;
                            s.starter = p.starter;
                            s.starterName = p.starterName;
                            s.user = p.user;
                            s.host = p.host;
                            s.fingerprint = p.fingerprint;
                            s.key = p.key;
                            s.askPin = p.askPin;
                            s.tries = p.tries;
                            s.untilLock = p.untilLock;
                        } else {
                            s.exe = p.exe;
                            s.requester = p.requester;
                            s.requesterName = p.requesterName;
                            s.starter = p.starter;
                            s.starterName = p.starterName;
                            s.reported = p.reported;
                            s.kind = p.kind;
                            s.title = p.title;
                            s.description = p.description;
                            s.prompt = p.prompt;
                            s.ok = p.ok;
                            s.cancel = p.cancel;
                        }
                    },
                    prompt->prompt);
            std::optional<Scripted> next;
            std::string program;
            {
                std::lock_guard lock(m_mutex);
                m_seen.push_back(s);
                if (const auto it = m_launches.find(s.inode); s.type == kLaunchQuery && it != m_launches.end())
                    program = it->second;
                if (s.type != kStateNote && s.type != kLaunchQuery && !m_script.empty()) {
                    next = m_script.front();
                    m_script.pop_front();
                }
            }
            if (s.type == kStateNote)
                continue;
            Result<ByteView> reply = fail(Errc::Policy);
            if (s.type == kLaunchQuery)
                reply = encodeAnswer(out, s.type, prompt->header.id, LaunchAnswer{ program });
            else if (!next) // nothing scripted: refuse, so an unexpected prompt cannot hang the test
                reply = encodeAnswerError(out, s.type, prompt->header.id, { Errc::Policy });
            else if (s.type == kSshSignPrompt)
                reply = encodeAnswer(out, s.type, prompt->header.id,
                                     SshAnswer{ next->consent.value_or(Consent::Deny), view(next->pin) });
            else if (!takesSecret(s.type))
                reply = encodeAnswer(out, s.type, prompt->header.id, next->consent.value_or(Consent::Deny));
            else
                reply = encodeAnswer(out, s.type, prompt->header.id, UnlockAnswer{ next->cancel, view(next->pin) });
            if (!reply || send(m_fd.get(), reply->data(), reply->size(), MSG_NOSIGNAL) < 0)
                return;
        }
    }

    Fd m_fd;
    std::mutex m_mutex;
    std::deque<Scripted> m_script;
    std::vector<Seen> m_seen;
    std::map<uint64_t, std::string> m_launches;
    std::thread m_thread;
};

// A vault directory with a PIV-shaped recipient, a recovery key and a passphrase (cheapest Argon2id).
struct VaultDir
{
    std::string dir;
    SecureBuffer master = secure(vault::kMasterSize, 0x4d);
    SecureBuffer recoveryKey = secure(custody::kRecoveryKeySize, 0x52);
    std::string recoveryText;

    // at: the directory (created); empty: a new temporary one. withCard: a PIV-shaped recipient first;
    // leave it out for any test that runs the real bsecret-core, which would open the host's card.
    explicit VaultDir(bool create = true, std::string at = {}, bool withCard = true)
    {
        if (at.empty()) {
            char tmpl[] = "/tmp/bsecret-core-XXXXXX";
            REQUIRE(mkdtemp(tmpl));
            dir = tmpl;
        } else {
            dir = std::move(at);
            std::filesystem::create_directories(dir);
        }
        auto text = custody::formatRecoveryKey(recoveryKey.span());
        REQUIRE(text);
        recoveryText = std::string(bsecret::text(text->span()));
        if (!create)
            return;
        vault::Vault v = vault::newVault();
        const Bytes g = test::hex(
                "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"
                "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f");
        const SecureBuffer kek = secure(crypto::kKeySize, 0x99);
        if (withCard)
            v.recipients.push_back(vault::wrapMaster(vault::kTypePivP384,
                                                     vault::pivPrefix({ 0x82, vault::kAlgP384, g, g, view("card") }),
                                                     v.id, key(kek), key(master)));
        auto recovery = custody::recoveryRecipient(recoveryKey.span(), v.id, key(master));
        auto passphrase = custody::passphraseRecipient(view(kPassphrase), { 1, 8 }, v.id, key(master));
        REQUIRE(recovery);
        REQUIRE(passphrase);
        v.recipients.push_back(std::move(*recovery));
        v.recipients.push_back(std::move(*passphrase));
        auto bytes = vault::writeVault(v, key(master));
        REQUIRE(bytes);
        REQUIRE(vault::writeVaultFile(dir, *bytes));
    }
    VaultDir(const VaultDir &) = delete;
    VaultDir &operator=(const VaultDir &) = delete;
    ~VaultDir()
    {
        std::error_code ignored;
        std::filesystem::remove_all(dir, ignored);
    }

    vault::Vault reopen() const
    {
        auto file = vault::readVaultFile(dir);
        REQUIRE(file);
        auto v = vault::openVault(*file, key(master));
        REQUIRE(v);
        return std::move(*v);
    }
};

} // namespace bsecret::test
