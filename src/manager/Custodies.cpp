// SPDX-License-Identifier: GPL-3.0-or-later
#include "Custodies.hpp"

#include <QCheckBox>
#include <QDialogButtonBox>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QPointer>
#include <QPushButton>
#include <QToolButton>
#include <QVBoxLayout>

namespace bsecret::manager {

namespace {

constexpr uint8_t kP384 = 0x14;

QLabel *wrapped(const QString &text = {})
{
    auto *l = new QLabel(text);
    l->setTextFormat(Qt::PlainText);
    l->setWordWrap(true);
    return l;
}

} // namespace

QString slotText(uint8_t slot)
{
    return QStringLiteral("%1").arg(slot, 2, 16, QLatin1Char('0')).toUpper();
}

QString algText(uint8_t alg)
{
    switch (alg) {
    case 0x03:
        return QStringLiteral("3DES");
    case 0x06:
        return QStringLiteral("RSA-1024");
    case 0x07:
        return QStringLiteral("RSA-2048");
    case 0x08:
        return QStringLiteral("AES-128");
    case 0x0A:
        return QStringLiteral("AES-192");
    case 0x0C:
        return QStringLiteral("AES-256");
    case 0x11:
        return QStringLiteral("P-256");
    case kP384:
        return QStringLiteral("P-384");
    }
    return SetupPage::tr("algorithm %1").arg(alg, 2, 16, QLatin1Char('0'));
}

QList<uint8_t> Machine::p384Slots() const
{
    QList<uint8_t> out;
    for (const proto::CardSlot &c : cardSlots) {
        if (proto::retiredCardSlot(c.slot) && c.alg == kP384)
            out.append(c.slot);
    }
    return out;
}

uint8_t Machine::freeSlot() const
{
    for (const proto::CardSlot &c : cardSlots) {
        if (proto::retiredCardSlot(c.slot) && c.alg == 0 && !(c.usedBy & proto::kUsedByVault))
            return c.slot;
    }
    return 0;
}

Machine machineFrom(const proto::CardInfoReply &info, bool tpm)
{
    Machine m;
    m.cardRead = true;
    m.reader = info.reader;
    m.card = info.present;
    m.pinTries = info.pinTries;
    m.pukTries = info.pukTries;
    m.keyAlg = info.keyAlg;
    m.keyDefault = info.keyDefault;
    for (const proto::CardSlot &c : info.cardSlots)
        m.cardSlots.append(c);
    m.tpm = tpm;
    return m;
}

QString custodyText(const Custody &c)
{
    switch (c.type) {
    case proto::kCustodyPiv:
        return c.label.isEmpty() ? SetupPage::tr("card slot %1").arg(slotText(c.slot))
                                 : SetupPage::tr("card slot %1 “%2”").arg(slotText(c.slot), c.label);
    case proto::kCustodyTpm:
        return SetupPage::tr("TPM");
    case proto::kCustodyPassphrase:
        return SetupPage::tr("passphrase");
    case proto::kCustodyRecovery:
        return SetupPage::tr("recovery key");
    }
    return SetupPage::tr("custody %1").arg(c.type);
}

SetupPage::SetupPage(QWidget *parent) : QWidget(parent)
{
    auto *title = new QLabel(tr("Create your vault"));
    title->setTextFormat(Qt::PlainText);
    QFont big = title->font();
    big.setPointSizeF(big.pointSizeF() * 1.4);
    big.setBold(true);
    title->setFont(big);
    auto *intro = wrapped(tr("B.Secret has no vault for you yet. Choose what will open it; B.Secret tries them in this "
                             "order, and you can change them later. B.Secret then asks for the TPM PIN or the "
                             "passphrase and shows the recovery key in its own prompts."));

    auto *cardTitle = new QLabel(tr("Smart card"));
    QFont bold = cardTitle->font();
    bold.setBold(true);
    cardTitle->setFont(bold);
    m_cards = new QVBoxLayout;
    m_cardNote = wrapped();
    auto *look = new QPushButton(tr("Look again"));
    connect(look, &QPushButton::clicked, this, &SetupPage::lookAgain);
    look->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
    auto *noteRow = new QHBoxLayout;
    noteRow->addWidget(m_cardNote, 1);
    noteRow->addStretch();
    noteRow->addWidget(look);

    m_tpm = new QCheckBox(tr("This computer's TPM, with a PIN"));
    m_passphrase = new QCheckBox(tr("A passphrase"));
    m_recovery = new QCheckBox(tr("A recovery key, shown once for you to write down"));
    m_recovery->setChecked(true); // E6: card and recovery key
    m_warning = wrapped();
    m_create = new QPushButton(tr("Create vault"));
    connect(m_create, &QPushButton::clicked, this, &SetupPage::create);
    m_generate = new QPushButton;
    m_generate->setToolTip(tr("B.Secret asks for the card's management key in its own prompt"));
    connect(m_generate, &QPushButton::clicked, this, [this] {
        if (m_freeSlot)
            emit generate(m_freeSlot);
    });
    for (QCheckBox *box : { m_tpm, m_passphrase, m_recovery })
        connect(box, &QCheckBox::toggled, this, &SetupPage::update);

    auto *column = new QVBoxLayout;
    column->addWidget(title);
    column->addWidget(intro);
    column->addSpacing(8);
    column->addWidget(cardTitle);
    column->addLayout(m_cards);
    column->addLayout(noteRow);
    column->addWidget(m_generate, 0, Qt::AlignLeft);
    column->addSpacing(8);
    column->addWidget(m_tpm);
    column->addWidget(m_passphrase);
    column->addWidget(m_recovery);
    column->addWidget(m_warning);
    column->addWidget(m_create, 0, Qt::AlignLeft);
    auto *box = new QWidget;
    box->setLayout(column);
    box->setFixedWidth(560);
    // Centred by stretches, not an alignment: a layout honours no height-for-width of a widget added with one, and the
    // wrapped text would be cut.
    auto *row = new QHBoxLayout;
    row->addStretch();
    row->addWidget(box);
    row->addStretch();
    auto *outer = new QVBoxLayout(this);
    outer->addStretch();
    outer->addLayout(row);
    outer->addStretch(2);
    setMachine({});
}

void SetupPage::setMachine(const Machine &machine)
{
    qDeleteAll(m_cardBoxes);
    qDeleteAll(m_cardLabels);
    m_cardBoxes.clear();
    m_cardLabels.clear();
    while (QLayoutItem *item = m_cards->takeAt(0))
        delete item;
    bool first = true;
    for (const proto::CardSlot &k : machine.cardSlots) {
        if (!proto::retiredCardSlot(k.slot) || k.alg == 0)
            continue; // a custody takes a key in a retired slot
        auto *box = new QCheckBox;
        auto *label = new QLineEdit;
        label->setMaxLength(static_cast<int>(proto::kMaxCustodyLabel));
        label->setPlaceholderText(tr("label, e.g. work card"));
        if (k.alg == kP384) {
            box->setText(tr("Card slot %1 (P-384 key)").arg(slotText(k.slot)));
            box->setChecked(first);
            first = false;
        } else {
            box->setText(tr("Card slot %1 holds a %2 key: B.Secret needs P-384").arg(slotText(k.slot), algText(k.alg)));
            box->setEnabled(false);
            label->hide();
        }
        box->setProperty("slot", k.slot);
        label->setEnabled(box->isChecked());
        connect(box, &QCheckBox::toggled, label, &QLineEdit::setEnabled);
        connect(box, &QCheckBox::toggled, this, &SetupPage::update);
        auto *row = new QHBoxLayout;
        row->addWidget(box);
        row->addWidget(label, 1);
        m_cards->addLayout(row);
        m_cardBoxes.append(box);
        m_cardLabels.append(label);
    }
    m_freeSlot = machine.card ? machine.freeSlot() : 0;
    if (!machine.cardRead)
        m_cardNote->setText(tr("B.Secret could not read the card for this window."));
    else if (!machine.reader)
        m_cardNote->setText(tr("No card reader found. Connect it, then look again."));
    else if (!machine.card)
        m_cardNote->setText(tr("No smart card found. Insert it, then look again."));
    else if (first && m_freeSlot)
        m_cardNote->setText(tr("The card has no P-384 key in a retired slot (82 to 95) yet: generate one."));
    else if (first)
        m_cardNote->setText(tr("The card has no P-384 key in a retired slot (82 to 95), and no empty one to generate "
                               "a key in."));
    else
        m_cardNote->setText(QString());
    m_generate->setText(tr("Generate a P-384 key in card slot %1").arg(slotText(m_freeSlot)));
    m_generate->setVisible(m_freeSlot != 0);
    m_cardNote->setVisible(!m_cardNote->text().isEmpty());
    m_tpm->setEnabled(machine.tpm);
    if (!machine.tpm) {
        m_tpm->setChecked(false);
        m_tpm->setText(tr("This computer has no TPM"));
    } else {
        m_tpm->setText(tr("This computer's TPM, with a PIN"));
    }
    update();
}

void SetupPage::setBusy(bool busy)
{
    m_busy = busy;
    update();
}

QList<Custody> SetupPage::wanted() const
{
    QList<Custody> out;
    for (qsizetype i = 0; i < m_cardBoxes.size(); ++i) {
        if (m_cardBoxes[i]->isChecked() && m_cardBoxes[i]->isEnabled())
            out.append({ proto::kCustodyPiv, static_cast<uint8_t>(m_cardBoxes[i]->property("slot").toUInt()),
                         m_cardLabels[i]->text().trimmed() });
    }
    if (m_tpm->isChecked())
        out.append({ proto::kCustodyTpm, 0, {} });
    if (m_passphrase->isChecked())
        out.append({ proto::kCustodyPassphrase, 0, {} });
    if (m_recovery->isChecked())
        out.append({ proto::kCustodyRecovery, 0, {} });
    return out;
}

void SetupPage::update()
{
    const QList<Custody> w = wanted();
    m_create->setEnabled(!w.isEmpty() && !m_busy);
    m_generate->setEnabled(!m_busy);
    const bool escrow = m_passphrase->isChecked() || m_recovery->isChecked();
    m_warning->setText(w.isEmpty()      ? tr("Choose at least one.")
                               : escrow ? QString()
                                        : tr("Without a passphrase or a recovery key, losing the card or this "
                                             "computer's TPM loses your secrets."));
    m_warning->setVisible(!m_warning->text().isEmpty());
}

CustodyDialog::CustodyDialog(const QList<Custody> &current, const Machine &machine, GenerateKey generate,
                             QWidget *parent)
    : QDialog(parent), m_current(current), m_machine(machine), m_generateKey(std::move(generate))
{
    setWindowTitle(tr("Custodies"));
    for (qsizetype i = 0; i < current.size(); ++i)
        m_rows.append({ static_cast<int>(i), current[i] });

    auto *intro = wrapped(tr("What opens your vault, in the order B.Secret tries it. Changes are sent together "
                             "when you apply them, and B.Secret asks you to confirm them."));
    m_list = new QListWidget;
    connect(m_list, &QListWidget::currentRowChanged, this, [this](int) { refresh(m_list->currentRow()); });

    m_add = new QToolButton;
    m_add->setText(tr("Add"));
    m_add->setPopupMode(QToolButton::InstantPopup);
    auto *menu = new QMenu(m_add);
    for (const uint8_t slot : machine.p384Slots()) {
        QAction *a = menu->addAction(tr("Card slot %1").arg(slotText(slot)));
        a->setData(QVariant::fromValue(int(slot)));
        connect(a, &QAction::triggered, this, [this, slot] {
            bool ok = false;
            const QString label = QInputDialog::getText(this, tr("Card slot %1").arg(slotText(slot)), tr("Label:"),
                                                        QLineEdit::Normal, {}, &ok);
            if (ok)
                addCard(slot, label.trimmed().left(static_cast<int>(proto::kMaxCustodyLabel)));
        });
    }
    if (m_generateKey) {
        // Its slot is chosen when the menu opens: the first empty retired slot not in the list yet.
        m_newKey = menu->addAction(QString());
        connect(m_newKey, &QAction::triggered, this, [this] {
            const uint8_t slot = freeSlot();
            bool ok = false;
            const QString label = QInputDialog::getText(this, tr("A new key in card slot %1").arg(slotText(slot)),
                                                        tr("Label for the new key:"), QLineEdit::Normal, {}, &ok);
            if (ok && slot)
                generateCard(slot, label.trimmed().left(static_cast<int>(proto::kMaxCustodyLabel)));
        });
    }
    if (machine.tpm)
        connect(menu->addAction(tr("This computer's TPM")), &QAction::triggered, this,
                [this] { addNew(proto::kCustodyTpm); });
    connect(menu->addAction(tr("A passphrase")), &QAction::triggered, this,
            [this] { addNew(proto::kCustodyPassphrase); });
    connect(menu->addAction(tr("A recovery key")), &QAction::triggered, this,
            [this] { addNew(proto::kCustodyRecovery); });
    connect(menu, &QMenu::aboutToShow, this, [this, menu] {
        for (QAction *a : menu->actions()) {
            if (a == m_newKey) {
                const uint8_t slot = freeSlot();
                a->setText(slot ? tr("A new key in card slot %1…").arg(slotText(slot))
                                : tr("A new key on the card (no empty retired slot)"));
                a->setEnabled(slot != 0 && m_rows.size() < static_cast<qsizetype>(proto::kMaxEnrol));
                continue;
            }
            const bool card = a->data().isValid();
            const uint8_t slot = static_cast<uint8_t>(a->data().toInt());
            bool used = false;
            for (const Choice &c : m_rows)
                used |= card && c.custody.type == proto::kCustodyPiv && c.custody.slot == slot;
            if (!card) {
                const QString t = a->text();
                used = (t == tr("This computer's TPM") && has(proto::kCustodyTpm))
                        || (t == tr("A passphrase") && has(proto::kCustodyPassphrase))
                        || (t == tr("A recovery key") && has(proto::kCustodyRecovery));
            }
            a->setEnabled(!used && m_rows.size() < static_cast<qsizetype>(proto::kMaxEnrol));
        }
    });
    m_add->setMenu(menu);
    m_remove = new QPushButton(tr("Remove"));
    m_change = new QPushButton(tr("Change"));
    m_change->setToolTip(tr("A new TPM PIN, passphrase or recovery key"));
    m_up = new QPushButton(tr("Move up"));
    m_down = new QPushButton(tr("Move down"));
    connect(m_remove, &QPushButton::clicked, this, [this] { removeAt(currentRow()); });
    connect(m_change, &QPushButton::clicked, this, [this] { changeAt(currentRow()); });
    connect(m_up, &QPushButton::clicked, this, [this] { move(currentRow(), -1); });
    connect(m_down, &QPushButton::clicked, this, [this] { move(currentRow(), 1); });
    auto *buttons = new QVBoxLayout;
    for (QWidget *w : std::initializer_list<QWidget *>{ m_add, m_remove, m_change, m_up, m_down })
        buttons->addWidget(w);
    buttons->addStretch();
    auto *middle = new QHBoxLayout;
    middle->addWidget(m_list, 1);
    middle->addLayout(buttons);

    m_note = wrapped();
    auto *box = new QDialogButtonBox(QDialogButtonBox::Apply | QDialogButtonBox::Cancel);
    m_apply = box->button(QDialogButtonBox::Apply);
    connect(m_apply, &QPushButton::clicked, this, &QDialog::accept);
    connect(box, &QDialogButtonBox::rejected, this, &QDialog::reject);

    auto *layout = new QVBoxLayout(this);
    layout->addWidget(intro);
    layout->addLayout(middle, 1);
    layout->addWidget(m_note);
    layout->addWidget(box);
    resize(560, 420);
    refresh(0);
}

bool CustodyDialog::has(uint16_t type) const
{
    return std::ranges::any_of(m_rows, [type](const Choice &c) { return c.custody.type == type; });
}

int CustodyDialog::currentRow() const
{
    return m_list->currentRow();
}

bool CustodyDialog::changed() const
{
    if (m_rows.size() != m_current.size())
        return true;
    for (qsizetype i = 0; i < m_rows.size(); ++i) {
        if (m_rows[i].keep != i)
            return true;
    }
    return false;
}

bool CustodyDialog::rotates() const
{
    qsizetype kept = 0;
    for (const Choice &c : m_rows)
        kept += c.keep >= 0;
    return kept < m_current.size();
}

QString CustodyDialog::note() const
{
    return m_note->text();
}

void CustodyDialog::addCard(uint8_t slot, const QString &label)
{
    m_rows.append(Choice{ -1, Custody{ proto::kCustodyPiv, slot, label } });
    refresh(static_cast<int>(m_rows.size()) - 1);
}

uint8_t CustodyDialog::freeSlot() const
{
    for (const proto::CardSlot &c : m_machine.cardSlots) {
        const bool listed = std::ranges::any_of(m_rows, [&](const Choice &r) {
            return r.custody.type == proto::kCustodyPiv && r.custody.slot == c.slot;
        });
        if (proto::retiredCardSlot(c.slot) && c.alg == 0 && !(c.usedBy & proto::kUsedByVault) && !listed)
            return c.slot;
    }
    return 0;
}

void CustodyDialog::generateCard(uint8_t slot, const QString &label)
{
    if (!m_generateKey || !slot)
        return;
    setEnabled(false);
    m_note->setText(tr("Answer B.Secret's question for the card's management key."));
    m_generateKey(slot, [self = QPointer(this), this, slot, label](const QString &error) {
        if (!self)
            return; // closed meanwhile
        setEnabled(true);
        if (!error.isEmpty()) {
            refresh(currentRow());
            m_note->setText(tr("No key was generated: %1").arg(error));
            return;
        }
        for (proto::CardSlot &c : m_machine.cardSlots) {
            if (c.slot == slot)
                c.alg = kP384;
        }
        addCard(slot, label);
    });
}

void CustodyDialog::addNew(uint16_t type)
{
    if (has(type))
        return;
    m_rows.append(Choice{ -1, Custody{ type, 0, {} } });
    refresh(static_cast<int>(m_rows.size()) - 1);
}

void CustodyDialog::removeAt(int row)
{
    if (row < 0 || row >= m_rows.size() || m_rows.size() <= 1)
        return; // the last custody stays
    m_rows.removeAt(row);
    refresh(std::min(row, static_cast<int>(m_rows.size()) - 1));
}

// A new PIN, passphrase or recovery key: the vault's one is removed and a new one takes its place.
void CustodyDialog::changeAt(int row)
{
    if (row < 0 || row >= m_rows.size() || m_rows[row].custody.type == proto::kCustodyPiv)
        return;
    m_rows[row].keep = -1;
    refresh(row);
}

void CustodyDialog::move(int row, int step)
{
    const int to = row + step;
    if (row < 0 || row >= m_rows.size() || to < 0 || to >= m_rows.size())
        return;
    m_rows.swapItemsAt(row, to);
    refresh(to);
}

void CustodyDialog::refresh(int select)
{
    {
        const QSignalBlocker blocker(m_list);
        m_list->clear();
        for (const Choice &c : m_rows) {
            QString text = custodyText(c.custody);
            text[0] = text[0].toUpper();
            if (c.keep < 0)
                text += QStringLiteral("  ·  ") + tr("new");
            m_list->addItem(text);
        }
        m_list->setCurrentRow(select);
    }
    const int row = m_list->currentRow();
    const bool valid = row >= 0 && row < m_rows.size();
    m_remove->setEnabled(valid && m_rows.size() > 1);
    m_change->setEnabled(valid && m_rows[row].keep >= 0 && m_rows[row].custody.type != proto::kCustodyPiv);
    m_up->setEnabled(valid && row > 0);
    m_down->setEnabled(valid && row + 1 < m_rows.size());
    m_apply->setEnabled(changed());

    QStringList removed;
    for (qsizetype i = 0; i < m_current.size(); ++i) {
        if (!std::ranges::any_of(m_rows, [i](const Choice &c) { return c.keep == i; }))
            removed.append(custodyText(m_current[i]));
    }
    QString note;
    if (!changed()) {
        note = tr("No change yet.");
    } else if (rotates()) {
        // Through a new master every custody but a card is made again (Custody.cpp in the core).
        const bool hadRecovery =
                std::ranges::any_of(m_current, [](const Custody &c) { return c.type == proto::kCustodyRecovery; });
        QStringList again;
        for (const Choice &c : m_rows) {
            if (c.custody.type == proto::kCustodyTpm)
                again.append(tr("a TPM PIN"));
            else if (c.custody.type == proto::kCustodyPassphrase)
                again.append(tr("a passphrase (the same or a new one)"));
            else if (c.custody.type == proto::kCustodyRecovery)
                again.append(hadRecovery ? tr("the recovery key, typed again, or a new one")
                                         : tr("a new recovery key, shown once"));
        }
        note = tr("Removed or changed: %1. So B.Secret makes a new master key.")
                       .arg(removed.join(QStringLiteral(", ")));
        if (!again.isEmpty())
            note += QLatin1Char(' ') + tr("In its prompts you then give %1.").arg(again.join(QStringLiteral("; ")));
        note += QLatin1Char(' ')
                + tr("Cards need nothing. A copy of the old vault file still opens with what opened it before.");
    } else {
        QStringList asks; // what the new custodies need in B.Secret's prompts; a card needs nothing
        for (const Choice &c : m_rows) {
            if (c.keep >= 0)
                continue;
            if (c.custody.type == proto::kCustodyTpm)
                asks.append(tr("a TPM PIN"));
            else if (c.custody.type == proto::kCustodyPassphrase)
                asks.append(tr("a passphrase"));
            else if (c.custody.type == proto::kCustodyRecovery)
                asks.append(tr("a new recovery key, shown once"));
        }
        note = tr("Nothing is removed, so the master key stays. B.Secret asks you to confirm");
        note += asks.isEmpty() ? QStringLiteral(".") : tr(", then for %1.").arg(asks.join(QStringLiteral("; ")));
    }
    m_note->setText(note);
}

} // namespace bsecret::manager
