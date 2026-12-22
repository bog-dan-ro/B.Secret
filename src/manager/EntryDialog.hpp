// SPDX-License-Identifier: GPL-3.0-or-later
// Creating or editing an entry (handoff 10, D2): label, group, owner ("Personal" or a program), the value (masked,
// revealable, generated on request) and the attributes. The value is typed here, in the manager's window (A1).
#pragma once

#include <QDialog>

#include <optional>
#include <utility>

class QComboBox;
class QLabel;
class QLineEdit;
class QTableWidget;
class QToolButton;

namespace bsecret::manager {

struct EntryFields
{
    QString owner; // "exe:/..." (the manager's own for Personal)
    QString collection;
    QString label;
    QList<std::pair<QString, QString>> attributes;
    std::optional<QByteArray> value; // empty optional: unchanged (an edit left the value alone)
};

class EntryDialog : public QDialog
{
    Q_OBJECT
public:
    // personal: the manager's own owner id; programs: the owners already in the vault; groups: the groups.
    // initial: an existing entry's fields (with its value when it is text), or the defaults for a new one.
    EntryDialog(const QString &personal, const QStringList &programs, const QStringList &groups,
                const EntryFields &initial, bool editing, QWidget *parent = nullptr);
    ~EntryDialog() override;

    EntryFields fields() const;

    // A password: 20 characters from letters, digits and a few signs, from the kernel's random source.
    static QString generatePassword();

private:
    void pickProgram(int index);
    void updateWarning();
    void updateOk();

    QString m_personal;
    QString m_originalOwner;
    QString m_originalGroup;
    bool m_editing = false;
    bool m_valueTouched = false;
    QLineEdit *m_label = nullptr;
    QComboBox *m_group = nullptr;
    QComboBox *m_owner = nullptr;
    QLineEdit *m_value = nullptr;
    QToolButton *m_show = nullptr;
    QTableWidget *m_attributes = nullptr;
    QLabel *m_warning = nullptr;
    int m_lastOwner = 0;
};

} // namespace bsecret::manager
