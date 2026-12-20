// SPDX-License-Identifier: GPL-3.0-or-later
#include "EntryModel.hpp"

#include "vault/Vault.hpp"

#include <QDateTime>
#include <QLocale>

namespace bsecret::manager {

namespace {

QString qstr(std::string_view s)
{
    return QString::fromUtf8(s.data(), static_cast<qsizetype>(s.size()));
}

} // namespace

Item itemFrom(const proto::ManagerItem &i)
{
    Item item;
    item.id = i.id;
    item.owner = qstr(i.owner);
    item.collection = qstr(i.collection);
    item.label = qstr(i.label);
    item.contentType = qstr(i.contentType);
    for (const proto::Attribute &a : i.attributes)
        item.attributes.append({ qstr(a.name), qstr(a.value) });
    item.created = static_cast<qint64>(i.created);
    item.modified = static_cast<qint64>(i.modified);
    item.always = (i.policy & vault::kPolicyAlways) != 0;
    return item;
}

bool isMarker(const Item &item)
{
    return item.contentType == qstr(kGroupMarker);
}

QString programOf(const QString &owner)
{
    return owner.startsWith(QLatin1String("exe:")) ? owner.mid(4) : owner;
}

EntryModel::EntryModel(QString personal, QObject *parent) : QAbstractTableModel(parent), m_personal(std::move(personal))
{
}

void EntryModel::setItems(QList<Item> items)
{
    beginResetModel();
    m_items = std::move(items);
    endResetModel();
}

const Item *EntryModel::item(const QModelIndex &index) const
{
    if (!index.isValid() || index.row() < 0 || index.row() >= m_items.size())
        return nullptr;
    return &m_items.at(index.row());
}

QString EntryModel::programName(const QString &owner) const
{
    return owner == m_personal ? tr("Personal") : programOf(owner);
}

int EntryModel::rowCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : static_cast<int>(m_items.size());
}

int EntryModel::columnCount(const QModelIndex &parent) const
{
    return parent.isValid() ? 0 : Columns;
}

QVariant EntryModel::data(const QModelIndex &index, int role) const
{
    const Item *i = item(index);
    if (!i)
        return {};
    if (role == kItemRole)
        return index.row();
    if (role == Qt::ToolTipRole && index.column() == Program)
        return programOf(i->owner);
    if (role == Qt::ToolTipRole && index.column() == Label && i->always)
        return tr("Released to its program without asking (single sign-on)");
    if (role != Qt::DisplayRole && role != Qt::EditRole)
        return {};
    switch (index.column()) {
    case Label:
        return i->always ? QStringLiteral("★ ") + i->label : i->label;
    case Program:
        return programName(i->owner);
    case Group:
        return i->collection;
    case Modified:
        if (role == Qt::EditRole)
            return i->modified; // sorts by time
        return QLocale().toString(QDateTime::fromSecsSinceEpoch(i->modified), QLocale::ShortFormat);
    }
    return {};
}

QVariant EntryModel::headerData(int section, Qt::Orientation orientation, int role) const
{
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole)
        return {};
    switch (section) {
    case Label:
        return tr("Label");
    case Program:
        return tr("Program");
    case Group:
        return tr("Group");
    case Modified:
        return tr("Modified");
    }
    return {};
}

// Qt 6.10 has begin/endFilterChange, and 6.13 deprecates invalidateFilter(); the floor is 6.8.
template <typename F>
void EntryFilter::change(F apply)
{
#if QT_VERSION >= QT_VERSION_CHECK(6, 10, 0)
    beginFilterChange();
    apply();
    endFilterChange(Direction::Rows);
#else
    apply();
    invalidateFilter();
#endif
}

void EntryFilter::setSection(Section section, const QString &value)
{
    change([&] {
        m_section = section;
        m_value = value;
    });
}

void EntryFilter::setText(const QString &text)
{
    change([&] { m_text = text; });
}

bool EntryFilter::filterAcceptsRow(int row, const QModelIndex &parent) const
{
    const auto *model = static_cast<const EntryModel *>(sourceModel());
    const Item *i = model->item(model->index(row, 0, parent));
    if (!i)
        return false;
    if (m_section == Section::Group && i->collection != m_value)
        return false;
    if (m_section == Section::Program && i->owner != m_value)
        return false;
    if (m_text.isEmpty())
        return true;
    const auto has = [&](const QString &s) { return s.contains(m_text, Qt::CaseInsensitive); };
    if (has(i->label) || has(i->collection) || has(model->programName(i->owner)))
        return true;
    for (const auto &[name, value] : i->attributes) {
        if (has(name) || has(value))
            return true;
    }
    return false;
}

} // namespace bsecret::manager
