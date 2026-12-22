// SPDX-License-Identifier: GPL-3.0-or-later
// The vault's custodies in the manager (handoff 10, stage 2, docs/manager.md): the setup page that creates a vault
// (Enrol), and the dialog that changes its custodies (CustodySet). Neither sees a PIN, a passphrase or a recovery key:
// B.QS asks for them in B.Secret's own prompts (D1).
#pragma once

#include "proto/Native.hpp"

#include <QDialog>
#include <QList>
#include <QWidget>

#include <functional>

class QAction;
class QCheckBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QPushButton;
class QToolButton;
class QVBoxLayout;

namespace bsecret::manager {

// A custody as Status names it, or as the manager wants it.
struct Custody
{
    uint16_t type = 0; // proto::kCustody*
    uint8_t slot = 0; // a card's
    QString label; // a card's
};
// "card slot 83 “work”", "TPM", "passphrase", "recovery key".
QString custodyText(const Custody &c);

// What this machine offers: the card as CardInfo read it (no PIN), and a TPM (Status).
struct Machine
{
    bool cardRead = false; // CardInfo answered
    bool reader = false; // a card reader is there
    bool card = false; // a PIV card is in a reader
    int pinTries = -1, pukTries = -1; // -1: the card did not say
    uint8_t keyAlg = 0; // the management key's algorithm
    proto::KeyDefault keyDefault = proto::KeyDefault::Unknown;
    QList<proto::CardSlot> cardSlots; // every slot the card has, 9A..9E and the retired ones; alg 0: empty
    bool tpm = false;

    // The retired slots holding a P-384 key (what a custody takes), and the first empty retired slot no custody of the
    // vault uses (0: none), where a key can be generated.
    QList<uint8_t> p384Slots() const;
    uint8_t freeSlot() const;
};
Machine machineFrom(const proto::CardInfoReply &info, bool tpm);
// "card slot 83", "P-384", for people.
QString slotText(uint8_t slot);
QString algText(uint8_t alg);
// A key is generated in a retired slot (CardGenerate; B.QS asks for the management key): done gets an empty text, or
// what went wrong.
using GenerateKey = std::function<void(uint8_t slot, std::function<void(const QString &error)> done)>;

// An item of the list the manager asks for: keep the vault's custody at keep, or (keep < 0) a new one.
struct Choice
{
    int keep = -1;
    Custody custody;
};

// The page shown while there is no vault: the custodies to create it with, in the order B.Secret will try them —
// each card slot holding a P-384 key (with a label), the TPM if there is one, a passphrase, a recovery key; the first
// card key and the recovery key chosen to begin with (E6).
class SetupPage : public QWidget
{
    Q_OBJECT
public:
    explicit SetupPage(QWidget *parent = nullptr);
    void setMachine(const Machine &machine);
    void setBusy(bool busy);
    QList<Custody> wanted() const;

    // For tests and the window: the choices on the page.
    QList<QCheckBox *> cardBoxes() const { return m_cardBoxes; }
    QCheckBox *tpmBox() const { return m_tpm; }
    QCheckBox *passphraseBox() const { return m_passphrase; }
    QCheckBox *recoveryBox() const { return m_recovery; }
    QPushButton *createButton() const { return m_create; }
    QPushButton *generateButton() const { return m_generate; }

Q_SIGNALS:
    void create();
    void lookAgain();
    void generate(uint8_t slot); // a P-384 key in this empty retired slot

private:
    void update();

    QVBoxLayout *m_cards = nullptr;
    QLabel *m_cardNote = nullptr;
    QList<QCheckBox *> m_cardBoxes;
    QList<QLineEdit *> m_cardLabels;
    QCheckBox *m_tpm = nullptr;
    QCheckBox *m_passphrase = nullptr;
    QCheckBox *m_recovery = nullptr;
    QLabel *m_warning = nullptr;
    QPushButton *m_create = nullptr;
    QPushButton *m_generate = nullptr;
    uint8_t m_freeSlot = 0;
    bool m_busy = false;
};

// The vault's custodies, changed together and sent once: add (a card slot, the TPM, a passphrase, a recovery key),
// remove, change (a new TPM PIN, passphrase or recovery key), move up and down. It says beforehand what the change
// will cost: anything removed or changed makes a new master key (decision 5).
class CustodyDialog : public QDialog
{
    Q_OBJECT
public:
    // generate: makes a key in an empty retired slot for the Add menu's "a new key"; none: not offered.
    CustodyDialog(const QList<Custody> &current, const Machine &machine, GenerateKey generate = {},
                  QWidget *parent = nullptr);

    QList<Choice> choices() const { return m_rows; }
    bool changed() const;
    bool rotates() const;
    QString note() const;

    // The actions, public for tests; row is a position in the list.
    void addCard(uint8_t slot, const QString &label);
    void addNew(uint16_t type);
    // A new P-384 key in slot (B.QS asks for the card's management key), then added as a card custody with label.
    void generateCard(uint8_t slot, const QString &label);
    uint8_t freeSlot() const; // the first empty retired slot the list does not name; 0: none
    void removeAt(int row);
    void changeAt(int row);
    void move(int row, int step);
    int currentRow() const;

private:
    void refresh(int select);
    bool has(uint16_t type) const;

    QList<Custody> m_current;
    Machine m_machine;
    GenerateKey m_generateKey;
    QAction *m_newKey = nullptr;
    QList<Choice> m_rows;
    QListWidget *m_list = nullptr;
    QToolButton *m_add = nullptr;
    QPushButton *m_remove = nullptr;
    QPushButton *m_change = nullptr;
    QPushButton *m_up = nullptr;
    QPushButton *m_down = nullptr;
    QLabel *m_note = nullptr;
    QPushButton *m_apply = nullptr;
};

} // namespace bsecret::manager
