// SPDX-License-Identifier: GPL-3.0-or-later
// bsecret-core's request handling: the broker forwards each client request with the peer it resolved
// (docs/protocols.md §2); the core re-checks the peer, decodes the request again and runs it on the
// vault. One request at a time: a request that needs the master while locked waits for the unlock
// prompt, a raw release for the consent prompt (protocol decisions P4, P7).
// Holds the vault's flock for its whole life: a second core of the same user gets Errc::Busy.
#pragma once

#include "Prompter.hpp"
#include "Unlock.hpp"
#include "proto/CoreChannel.hpp"
#include "proto/Native.hpp"

#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>

namespace bsecret::core {

class Core
{
public:
    // dir: the vault directory ($XDG_DATA_HOME/bsecret), created 0700 if missing. managerPath: the installed
    // bsecret-manager, the only executable the manager operations answer (docs/manager.md); empty: none does.
    static Result<std::unique_ptr<Core>> open(const std::string &dir, std::unique_ptr<Prompter> prompter,
                                              Custodies custodies, std::string managerPath = {});

    // One Forward from the broker -> the Back to send it (a view into the core's own buffer, valid
    // until the next call or wipeOutput()). Fails only if the Forward itself is malformed: a broker
    // fault, never a client's; every client error is a reply.
    Result<ByteView> handleForward(ByteView forward);
    // Wipes the last Back (it can hold a secret value) once it has been sent.
    void wipeOutput();

    bool locked() const { return m_master.size() == 0; }
    void lock();

    // The lock on card removal: while the vault is open through the card, whether that card is still in its
    // reader as it was at the unlock. Absent, taken out and put back since, or a check that fails: the vault
    // is locked (audit "lock reason=card-removed|card-unknown"). The caller checks before each request and
    // every kCardCheckMs while waiting.
    static constexpr int kCardCheckMs = 1000;
    bool watchingCard() const { return m_cardEvents.has_value(); }
    void checkCard();

private:
    Core(std::string dir, Fd lock, std::unique_ptr<Prompter> prompter, Custodies custodies, std::string managerPath,
         SecureBuffer reply, SecureBuffer out);

    Result<ByteView> handle(const proto::Peer &peer, ByteView message);
    Result<ByteView> run(const proto::Peer &peer, const proto::Header &header, const proto::Request &request);
    Result<void> unlock();
    Result<void> commit(vault::Vault next);
    crypto::Key master() const;
    const vault::Entry *findOwn(ByteView owner, const proto::SecretId &id) const;
    Result<void> consent(const proto::Peer &peer, const vault::Entry &entry);
    bool launched(const proto::Peer &peer);
    void audit(proto::Op op, const proto::Peer &peer, const proto::Request &request,
               const Result<ByteView> &reply) const;

    Result<ByteView> status(const proto::Header &h);
    Result<ByteView> store(const proto::Peer &peer, const proto::Header &h, const proto::StoreRequest &r);
    Result<ByteView> search(const proto::Peer &peer, const proto::Header &h, const proto::SearchRequest &r);
    Result<ByteView> get(const proto::Peer &peer, const proto::Header &h, const proto::GetRequest &r);
    Result<ByteView> remove(const proto::Peer &peer, const proto::Header &h, const proto::DeleteRequest &r);
    Result<ByteView> hmac(const proto::Peer &peer, const proto::Header &h, const proto::HmacRequest &r);
    Result<ByteView> derive(const proto::Peer &peer, const proto::Header &h, const proto::DeriveRequest &r);
    Result<ByteView> enrol(const proto::Peer &peer, const proto::Header &h, const proto::EnrolRequest &r);
    Result<ByteView> item(const proto::Peer &peer, const proto::Header &h, const proto::ItemRequest &r);
    Result<ByteView> ask(const proto::Peer &peer, const proto::Header &h, const proto::AskRequest &r);
    Result<ByteView> update(const proto::Peer &peer, const proto::Header &h, const proto::UpdateRequest &r);
    Result<ByteView> sso(const proto::Peer &peer, const proto::Header &h, const proto::SsoRequest &r);
    // The manager's operations (Manager.cpp, docs/manager.md): every owner's entries. isManager is the gate,
    // checked before an unlock; managerGrant asks B.QS once per manager process until the vault locks.
    bool isManager(const proto::Peer &peer);
    Result<void> managerGrant(const proto::Peer &peer);
    Result<ByteView> managerList(const proto::Peer &peer, const proto::Header &h, const proto::ManagerListRequest &r);
    Result<ByteView> managerGet(const proto::Peer &peer, const proto::Header &h, const proto::ManagerGetRequest &r);
    Result<ByteView> managerPut(const proto::Peer &peer, const proto::Header &h, const proto::ManagerPutRequest &r);
    Result<ByteView> managerChange(const proto::Peer &peer, const proto::Header &h,
                                   const proto::ManagerChangeRequest &r);
    // The vault's custodies (Custody.cpp): a manager operation, after the gate, the unlock and the grant, and always
    // B.QS's ConfirmCustody prompt. A removed custody makes a new master (decision 5). recoveryAgain: a recovery key
    // through it, retyped or new (how: "retyped" or "new").
    Result<ByteView> custodySet(const proto::Peer &peer, const proto::Header &h, const proto::CustodySetRequest &r);
    Result<vault::Recipient> recoveryAgain(const vault::Recipient &old, crypto::Key master, const char *&how);
    // The smart card (Card.cpp): what it holds and its tries, read without a PIN; its PIN and PUK; a key generated in an
    // empty retired slot. Behind the gate only, since the setup needs them before any vault exists; the CardSecret
    // prompts are the confirmation. askCard: one value typed in B.QS, copied into the arena.
    Result<ByteView> cardInfo(const proto::Header &h);
    Result<ByteView> cardPin(const proto::Peer &peer, const proto::Header &h, const proto::CardPinRequest &r);
    Result<ByteView> cardGenerate(const proto::Peer &peer, const proto::Header &h, const proto::CardGenerateRequest &r);
    Result<SecureBuffer> askCard(const proto::CardSecretPrompt &prompt);
    std::set<uint8_t> vaultSlots() const; // the card slots the vault's custodies use
    // B.Secret's SSH agent (Ssh.cpp): the card's key, a signature after consent. Need no vault.
    Result<ByteView> sshIdentities(const proto::Header &h);
    Result<ByteView> sshSign(const proto::Peer &peer, const proto::Header &h, const proto::SshSignRequest &r);
    Result<ByteView> sign(const proto::Peer &peer, const proto::Header &h, const proto::SshSignRequest &r,
                          std::string &target);

    std::string m_dir;
    std::string m_managerPath;
    Fd m_lock;
    std::unique_ptr<Prompter> m_prompter;
    Custodies m_custodies;
    SecureBuffer m_reply; // the native reply
    SecureBuffer m_out; // the Back around it
    SecureBuffer m_master; // empty while locked
    vault::Vault m_vault; // the decrypted index (metadata only) while unlocked
    std::set<std::pair<Bytes, proto::SecretId>> m_grants; // consent "until lock"
    std::optional<uint64_t> m_managerGrant; // the pidfd inode of the manager B.QS let in, until lock
    // The card PIN while the vault is unlocked (from a card unlock, or typed for a signature then), else
    // empty; and the SSH "until lock" grants, per program (owner) and host key.
    SecureBuffer m_cardPin;
    std::set<std::pair<Bytes, Bytes>> m_sshGrants;
    std::optional<uint32_t> m_cardEvents; // while opened by the card: its reader's event count at the unlock
    // For the request's audit line: the id a Store made, the consent decision of a Get, and why single
    // sign-on did not release a marked entry while it was on.
    std::optional<proto::SecretId> m_storedId;
    const char *m_decision = nullptr;
    const char *m_ssoReason = nullptr;
};

} // namespace bsecret::core
