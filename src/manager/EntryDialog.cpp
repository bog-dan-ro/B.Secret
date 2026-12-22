// SPDX-License-Identifier: GPL-3.0-or-later
#include "EntryDialog.hpp"

#include "EntryModel.hpp"

#include <QComboBox>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QRandomGenerator>
#include <QTableWidget>
#include <QToolButton>
#include <QVBoxLayout>

namespace bsecret::manager {

namespace {

constexpr int kOtherProgram = -1; // the "Other program…" item's data

} // namespace

EntryDialog::EntryDialog(const QString &personal, const QStringList &programs, const QStringList &groups,
                         const EntryFields &initial, bool editing, QWidget *parent)
    : QDialog(parent),
      m_personal(personal),
      m_originalOwner(initial.owner),
      m_originalGroup(initial.collection),
      m_editing(editing)
{
    setWindowTitle(editing ? tr("Edit entry") : tr("New entry"));
    auto *form = new QFormLayout;

    m_label = new QLineEdit(initial.label);
    m_label->setMaxLength(1024);
    form->addRow(tr("&Label:"), m_label);

    m_group = new QComboBox;
    m_group->setEditable(true);
    m_group->addItems(groups);
    m_group->setCurrentText(initial.collection);
    m_group->lineEdit()->setMaxLength(255);
    form->addRow(tr("&Group:"), m_group);

    m_owner = new QComboBox;
    m_owner->addItem(tr("Personal (only in this manager)"), personal);
    for (const QString &owner : programs) {
        if (owner != personal)
            m_owner->addItem(programOf(owner), owner);
    }
    if (!initial.owner.isEmpty() && m_owner->findData(initial.owner) < 0)
        m_owner->addItem(programOf(initial.owner), initial.owner);
    m_owner->addItem(tr("Other program…"), kOtherProgram);
    m_owner->setCurrentIndex(std::max(0, m_owner->findData(initial.owner.isEmpty() ? personal : initial.owner)));
    m_lastOwner = m_owner->currentIndex();
    m_owner->setToolTip(tr("The program that may fetch this secret (with your consent), or Personal: only you, here."));
    form->addRow(tr("&Belongs to:"), m_owner);

    m_value = new QLineEdit;
    m_value->setEchoMode(QLineEdit::Password);
    m_value->setMaxLength(static_cast<int>(proto::kMaxValue / 4)); // UTF-8: up to four bytes a character
    if (initial.value)
        m_value->setText(QString::fromUtf8(*initial.value));
    else if (editing)
        m_value->setPlaceholderText(tr("Unchanged (type to replace)"));
    m_show = new QToolButton;
    m_show->setText(tr("Show"));
    m_show->setCheckable(true);
    auto *generate = new QToolButton;
    generate->setText(tr("Generate"));
    auto *valueRow = new QHBoxLayout;
    valueRow->addWidget(m_value, 1);
    valueRow->addWidget(m_show);
    valueRow->addWidget(generate);
    auto *valueLabel = new QLabel(tr("&Secret:"));
    valueLabel->setBuddy(m_value); // a layout row gets no buddy by itself, and would show the "&"
    form->addRow(valueLabel, valueRow);

    m_attributes = new QTableWidget(0, 2);
    m_attributes->setHorizontalHeaderLabels({ tr("Name"), tr("Value") });
    m_attributes->horizontalHeader()->setStretchLastSection(true);
    m_attributes->verticalHeader()->hide();
    for (const auto &[name, value] : initial.attributes) {
        const int row = m_attributes->rowCount();
        m_attributes->insertRow(row);
        m_attributes->setItem(row, 0, new QTableWidgetItem(name));
        m_attributes->setItem(row, 1, new QTableWidgetItem(value));
    }
    auto *addAttribute = new QToolButton;
    addAttribute->setText(tr("Add"));
    auto *removeAttribute = new QToolButton;
    removeAttribute->setText(tr("Remove"));
    auto *attributeButtons = new QHBoxLayout;
    attributeButtons->addWidget(addAttribute);
    attributeButtons->addWidget(removeAttribute);
    attributeButtons->addStretch();
    auto *attributeBox = new QVBoxLayout;
    attributeBox->addWidget(m_attributes);
    attributeBox->addLayout(attributeButtons);
    auto *attributesWidget = new QWidget;
    attributesWidget->setLayout(attributeBox);
    attributesWidget->setVisible(!initial.attributes.isEmpty());
    auto *attributesToggle = new QToolButton;
    attributesToggle->setText(tr("Attributes"));
    attributesToggle->setCheckable(true);
    attributesToggle->setChecked(!initial.attributes.isEmpty());
    attributesToggle->setToolTip(tr("What programs search by, such as a server or a user name"));
    form->addRow(attributesToggle, attributesWidget);

    m_warning = new QLabel;
    m_warning->setTextFormat(Qt::PlainText);
    m_warning->setWordWrap(true);
    m_warning->setText(tr("Programs that look their secrets up by group may not find this one in another group."));
    m_warning->hide();

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    auto *layout = new QVBoxLayout(this);
    layout->addLayout(form);
    layout->addWidget(m_warning);
    layout->addWidget(buttons);

    connect(m_show, &QToolButton::toggled, this, [this](bool on) {
        m_value->setEchoMode(on ? QLineEdit::Normal : QLineEdit::Password);
        m_show->setText(on ? tr("Hide") : tr("Show"));
    });
    connect(generate, &QToolButton::clicked, this, [this] {
        m_value->setText(generatePassword());
        m_valueTouched = true;
    });
    connect(m_value, &QLineEdit::textEdited, this, [this] {
        m_valueTouched = true;
        updateOk();
    });
    connect(attributesToggle, &QToolButton::toggled, attributesWidget, &QWidget::setVisible);
    connect(addAttribute, &QToolButton::clicked, this, [this] {
        const int row = m_attributes->rowCount();
        m_attributes->insertRow(row);
        m_attributes->setItem(row, 0, new QTableWidgetItem);
        m_attributes->setItem(row, 1, new QTableWidgetItem);
        m_attributes->editItem(m_attributes->item(row, 0));
    });
    connect(removeAttribute, &QToolButton::clicked, this, [this] {
        if (m_attributes->currentRow() >= 0)
            m_attributes->removeRow(m_attributes->currentRow());
    });
    connect(m_owner, &QComboBox::activated, this, &EntryDialog::pickProgram);
    connect(m_group, &QComboBox::currentTextChanged, this, &EntryDialog::updateWarning);
    connect(m_label, &QLineEdit::textChanged, this, &EntryDialog::updateOk);
    connect(m_group, &QComboBox::currentTextChanged, this, &EntryDialog::updateOk);
    connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    updateWarning();
    updateOk();
    resize(520, sizeHint().height());
}

EntryDialog::~EntryDialog()
{
    m_value->clear();
}

void EntryDialog::pickProgram(int index)
{
    if (m_owner->itemData(index).toInt() != kOtherProgram || m_owner->itemData(index).typeId() != QMetaType::Int) {
        m_lastOwner = index;
        updateWarning();
        return;
    }
    const QString file =
            QFileDialog::getOpenFileName(this, tr("The program this secret belongs to"), QStringLiteral("/usr/bin"));
    const QString canonical = file.isEmpty() ? QString() : QFileInfo(file).canonicalFilePath();
    if (canonical.isEmpty()) {
        m_owner->setCurrentIndex(m_lastOwner);
        return;
    }
    const QString owner = QStringLiteral("exe:") + canonical;
    int at = m_owner->findData(owner);
    if (at < 0) {
        at = m_owner->count() - 1; // before "Other program…"
        m_owner->insertItem(at, canonical, owner);
    }
    m_owner->setCurrentIndex(at);
    m_lastOwner = at;
    updateWarning();
}

void EntryDialog::updateWarning()
{
    const QString owner = m_owner->currentData().toString();
    m_warning->setVisible(m_editing && owner != m_personal && owner == m_originalOwner
                          && m_group->currentText() != m_originalGroup);
}

void EntryDialog::updateOk()
{
    auto *box = findChild<QDialogButtonBox *>();
    if (!box)
        return;
    const bool needsValue = !m_editing;
    box->button(QDialogButtonBox::Ok)
            ->setEnabled(!m_label->text().trimmed().isEmpty() && !m_group->currentText().trimmed().isEmpty()
                         && (!needsValue || !m_value->text().isEmpty()));
}

EntryFields EntryDialog::fields() const
{
    EntryFields f;
    f.owner = m_owner->currentData().toString();
    f.collection = m_group->currentText().trimmed();
    f.label = m_label->text().trimmed();
    for (int row = 0; row < m_attributes->rowCount(); ++row) {
        const QTableWidgetItem *name = m_attributes->item(row, 0);
        const QTableWidgetItem *value = m_attributes->item(row, 1);
        if (name && !name->text().trimmed().isEmpty())
            f.attributes.append({ name->text().trimmed(), value ? value->text() : QString() });
    }
    if (!m_editing || m_valueTouched)
        f.value = m_value->text().toUtf8();
    return f;
}

QString EntryDialog::generatePassword()
{
    static const QString alphabet =
            QStringLiteral("abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789-_.!@#%+=");
    QString out;
    for (int i = 0; i < 20; ++i)
        out += alphabet.at(
                static_cast<qsizetype>(QRandomGenerator::system()->bounded(static_cast<quint32>(alphabet.size()))));
    return out;
}

} // namespace bsecret::manager
