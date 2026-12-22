// SPDX-License-Identifier: GPL-3.0-or-later
// The smart card in the manager (handoff 10, stage 3, D4, docs/manager.md): what CardInfo reads without a PIN — the
// PIN's and the PUK's tries, the management key's algorithm and whether it is still the factory default, every slot
// with its key and who uses it — and the card's operations: change the PIN or the PUK, unblock the PIN, generate a
// P-384 key in an empty retired slot. The manager never sees a PIN, a PUK or the management key: B.QS asks for them
// in B.Secret's CardSecret prompt (D1).
#pragma once

#include "Custodies.hpp"

#include <QDialog>

class QLabel;
class QPushButton;
class QTreeWidget;

namespace bsecret::manager {

class Connection;

// What a card operation's error means, for people.
QString cardErrorText(const Error &error);

class CardDialog : public QDialog
{
    Q_OBJECT
public:
    // custodies: the vault's (Status), for the labels of the slots the vault uses.
    CardDialog(Connection *connection, const QList<Custody> &custodies, QWidget *parent = nullptr);

    void read(const QString &then = {}); // CardInfo again; then: the message to show once read
    void pin(proto::CardAction action); // CardPin
    void generate(uint8_t slot); // CardGenerate

    // For tests and renders.
    const Machine &machine() const { return m_machine; }
    QString summary() const; // the reader, tries, management key and warning lines
    QString message() const;
    QTreeWidget *table() const { return m_table; }
    void selectSlot(uint8_t slot);
    QPushButton *generateButton() const { return m_generate; }
    bool busy() const { return m_busy; }

Q_SIGNALS:
    void generated(uint8_t slot); // a key was made: what the window shows of the card may change

private:
    void display(const Machine &machine); // not show(): QWidget has one
    void setBusy(bool busy, const QString &message = {});
    void selectionChanged();

    Connection *m_connection;
    QList<Custody> m_custodies;
    Machine m_machine;
    bool m_busy = false;
    QLabel *m_reader = nullptr;
    QLabel *m_pinTries = nullptr;
    QLabel *m_pukTries = nullptr;
    QLabel *m_keyAlg = nullptr;
    QLabel *m_warning = nullptr;
    QTreeWidget *m_table = nullptr;
    QLabel *m_message = nullptr;
    QPushButton *m_changePin = nullptr;
    QPushButton *m_changePuk = nullptr;
    QPushButton *m_unblock = nullptr;
    QPushButton *m_generate = nullptr;
    QPushButton *m_read = nullptr;
};

} // namespace bsecret::manager
