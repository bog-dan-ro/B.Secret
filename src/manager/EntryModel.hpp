// SPDX-License-Identifier: GPL-3.0-or-later
// What the manager lists (docs/manager.md): every owner's entries, metadata only, copied out of ManagerList replies.
// Every string is another program's data: shown as plain text only.
#pragma once

#include "proto/Native.hpp"

#include <QAbstractTableModel>
#include <QSortFilterProxyModel>

#include <utility>

namespace bsecret::manager {

// An empty group is kept as an entry the manager owns with this content type and no value (handoff 10, D2).
inline constexpr std::string_view kGroupMarker = "application/x.bsecret.group";

struct Item
{
    proto::SecretId id{};
    QString owner; // "exe:/usr/bin/balsa"
    QString collection;
    QString label;
    QString contentType;
    QList<std::pair<QString, QString>> attributes;
    qint64 created = 0;
    qint64 modified = 0;
    bool always = false; // single sign-on's "always for this program"
};

Item itemFrom(const proto::ManagerItem &i);
bool isMarker(const Item &item);
// "exe:/usr/bin/balsa" -> "/usr/bin/balsa"; anything else as it is.
QString programOf(const QString &owner);

class EntryModel : public QAbstractTableModel
{
    Q_OBJECT
public:
    enum Column { Label, Program, Group, Modified, Columns };
    static constexpr int kItemRole = Qt::UserRole + 1; // the row's index into items()

    explicit EntryModel(QString personal, QObject *parent = nullptr);

    void setItems(QList<Item> items);
    const QList<Item> &items() const { return m_items; }
    const Item *item(const QModelIndex &index) const;
    // "Personal" for the manager's own owner id, else the program's path.
    QString programName(const QString &owner) const;
    const QString &personal() const { return m_personal; }

    int rowCount(const QModelIndex &parent = {}) const override;
    int columnCount(const QModelIndex &parent = {}) const override;
    QVariant data(const QModelIndex &index, int role) const override;
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override;

private:
    QString m_personal;
    QList<Item> m_items;
};

// The sidebar's section (all, a group, a program) and the search field.
class EntryFilter : public QSortFilterProxyModel
{
    Q_OBJECT
public:
    enum class Section { All, Group, Program };
    using QSortFilterProxyModel::QSortFilterProxyModel;
    void setSection(Section section, const QString &value);
    void setText(const QString &text);

protected:
    bool filterAcceptsRow(int row, const QModelIndex &parent) const override;

private:
    template <typename F>
    void change(F apply);

    Section m_section = Section::All;
    QString m_value;
    QString m_text;
};

} // namespace bsecret::manager
