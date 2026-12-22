// SPDX-License-Identifier: GPL-3.0-or-later
#include "Card.hpp"

#include "Connection.hpp"

#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPointer>
#include <QPushButton>
#include <QTreeWidget>
#include <QVBoxLayout>

namespace bsecret::manager {

namespace {

constexpr int kSlotRole = Qt::UserRole + 1;

QLabel *plainLabel()
{
    auto *l = new QLabel;
    l->setTextFormat(Qt::PlainText);
    l->setWordWrap(true);
    return l;
}

QString purposeText(uint8_t slot)
{
    switch (slot) {
    case 0x9A:
        return CardDialog::tr("PIV authentication");
    case 0x9C:
        return CardDialog::tr("Digital signature");
    case 0x9D:
        return CardDialog::tr("Key management");
    case 0x9E:
        return CardDialog::tr("Card authentication");
    }
    return CardDialog::tr("Retired");
}

QString triesText(int tries, bool puk)
{
    if (tries < 0)
        return CardDialog::tr("the card does not say");
    if (tries == 0)
        return puk ? CardDialog::tr("blocked: the card's keys can only be erased now")
                   : CardDialog::tr("blocked: unblock it with the PUK");
    return CardDialog::tr("%n tries left", nullptr, tries);
}

} // namespace

QString cardErrorText(const Error &e)
{
    switch (e.code) {
    case Errc::Policy:
        return CardDialog::tr("cancelled, or refused (a slot that holds a key or that your vault uses, a slot that is "
                              "not a retired one, or a card used meanwhile).");
    case Errc::PinRefused:
        return CardDialog::tr("the PIN or PUK was wrong: %n tries left.", nullptr, static_cast<int>(e.detail));
    case Errc::PinBlocked:
        return CardDialog::tr("blocked: no tries left.");
    case Errc::AuthFailed:
        return CardDialog::tr("the management key was wrong.");
    case Errc::Malformed:
        return CardDialog::tr("what was typed does not fit (a management key is hexadecimal digits).");
    case Errc::CardStatus:
        return CardDialog::tr("the card refused (status %1).").arg(e.detail, 4, 16, QLatin1Char('0'));
    case Errc::Unsupported:
        return CardDialog::tr("no card, or a card that cannot do this.");
    case Errc::Transport:
        return CardDialog::tr("the card could not be reached.");
    default:
        return CardDialog::tr("error %1.").arg(static_cast<int>(e.code));
    }
}

CardDialog::CardDialog(Connection *connection, const QList<Custody> &custodies, QWidget *parent)
    : QDialog(parent), m_connection(connection), m_custodies(custodies)
{
    setWindowTitle(tr("Smart card"));
    m_reader = plainLabel();
    m_pinTries = plainLabel();
    m_pukTries = plainLabel();
    m_keyAlg = plainLabel();
    m_warning = plainLabel();
    QFont bold = m_warning->font();
    bold.setBold(true);
    m_warning->setFont(bold);
    m_changePin = new QPushButton(tr("Change PIN…"));
    m_unblock = new QPushButton(tr("Unblock PIN…"));
    m_changePuk = new QPushButton(tr("Change PUK…"));
    connect(m_changePin, &QPushButton::clicked, this, [this] { pin(proto::CardAction::ChangePin); });
    connect(m_unblock, &QPushButton::clicked, this, [this] { pin(proto::CardAction::UnblockPin); });
    connect(m_changePuk, &QPushButton::clicked, this, [this] { pin(proto::CardAction::ChangePuk); });
    auto *pinRow = new QHBoxLayout;
    pinRow->addWidget(m_pinTries, 1);
    pinRow->addWidget(m_changePin);
    pinRow->addWidget(m_unblock);
    auto *pukRow = new QHBoxLayout;
    pukRow->addWidget(m_pukTries, 1);
    pukRow->addWidget(m_changePuk);
    auto *form = new QFormLayout;
    form->addRow(tr("Card:"), m_reader);
    form->addRow(tr("PIN:"), pinRow);
    form->addRow(tr("PUK:"), pukRow);
    form->addRow(tr("Management key:"), m_keyAlg);

    m_table = new QTreeWidget;
    m_table->setRootIsDecorated(false);
    m_table->setHeaderLabels({ tr("Slot"), tr("Purpose"), tr("Key"), tr("Used by") });
    m_table->header()->setStretchLastSection(true);
    connect(m_table, &QTreeWidget::itemSelectionChanged, this, &CardDialog::selectionChanged);
    m_generate = new QPushButton(tr("Generate a P-384 key here…"));
    m_generate->setToolTip(tr("Only in an empty retired slot. B.Secret asks for the card's management key in its own "
                              "prompt; no certificate is written."));
    connect(m_generate, &QPushButton::clicked, this, [this] {
        const auto selected = m_table->selectedItems();
        if (!selected.isEmpty())
            generate(static_cast<uint8_t>(selected.first()->data(0, kSlotRole).toUInt()));
    });
    m_message = plainLabel();
    m_read = new QPushButton(tr("Read again"));
    connect(m_read, &QPushButton::clicked, this, [this] { read(); });
    auto *box = new QDialogButtonBox(QDialogButtonBox::Close);
    connect(box, &QDialogButtonBox::rejected, this, &QDialog::reject);
    auto *bottom = new QHBoxLayout;
    bottom->addWidget(m_read);
    bottom->addStretch();
    bottom->addWidget(box);
    auto *slotRow = new QHBoxLayout;
    slotRow->addStretch();
    slotRow->addWidget(m_generate);

    auto *layout = new QVBoxLayout(this);
    layout->addLayout(form);
    layout->addWidget(m_warning);
    layout->addWidget(m_table, 1);
    layout->addLayout(slotRow);
    layout->addWidget(m_message);
    layout->addLayout(bottom);
    resize(620, 560);
    display({});
    read();
}

QString CardDialog::summary() const
{
    return QStringList{ m_reader->text(), m_pinTries->text(), m_pukTries->text(), m_keyAlg->text(), m_warning->text() }
            .join(QLatin1Char('\n'));
}

QString CardDialog::message() const
{
    return m_message->text();
}

void CardDialog::setBusy(bool busy, const QString &message)
{
    m_busy = busy;
    if (!message.isEmpty())
        m_message->setText(message);
    display(m_machine);
}

void CardDialog::read(const QString &then)
{
    setBusy(true, then.isEmpty() ? tr("Reading the card (no PIN; a few seconds)…") : then);
    m_connection->call(
            proto::CardInfoRequest{}, [self = QPointer(this), this, then](const Result<proto::DecodedReply> &r) {
                if (!self)
                    return;
                if (!r || r->status) {
                    m_machine = Machine{};
                    setBusy(false, tr("The card could not be read: %1").arg(cardErrorText(r ? *r->status : r.error())));
                    return;
                }
                m_machine = machineFrom(std::get<proto::CardInfoReply>(r->body), false);
                m_message->setText(then);
                setBusy(false);
            });
}

void CardDialog::pin(proto::CardAction action)
{
    setBusy(true, tr("Answer B.Secret's questions: the card's values are typed there, not here."));
    m_connection->call(proto::CardPinRequest{ action },
                       [self = QPointer(this), this, action](const Result<proto::DecodedReply> &r) {
                           if (!self)
                               return;
                           const QString what = action == proto::CardAction::ChangePin ? tr("The PIN is changed.")
                                   : action == proto::CardAction::ChangePuk            ? tr("The PUK is changed.")
                                                                                       : tr("The PIN is unblocked.");
                           read(!r || r->status ? tr("Not done: %1").arg(cardErrorText(r ? *r->status : r.error()))
                                                : what);
                       });
}

void CardDialog::generate(uint8_t slot)
{
    setBusy(true, tr("Answer B.Secret's question for the card's management key."));
    m_connection->call(proto::CardGenerateRequest{ slot },
                       [self = QPointer(this), this, slot](const Result<proto::DecodedReply> &r) {
                           if (!self)
                               return;
                           const bool ok = r && !r->status;
                           const QString text = ok
                                   ? tr("A P-384 key is now in card slot %1. Add it to your vault "
                                        "under Custodies (or on the setup page).")
                                             .arg(slotText(slot))
                                   : tr("No key was generated: %1").arg(cardErrorText(r ? *r->status : r.error()));
                           read(text);
                           if (ok)
                               emit generated(slot);
                       });
}

void CardDialog::selectSlot(uint8_t slot)
{
    for (int i = 0; i < m_table->topLevelItemCount(); ++i) {
        QTreeWidgetItem *item = m_table->topLevelItem(i);
        if (item->data(0, kSlotRole).toUInt() == slot)
            m_table->setCurrentItem(item);
    }
}

void CardDialog::display(const Machine &m)
{
    const bool card = m.cardRead && m.card;
    m_reader->setText(!m.cardRead         ? tr("not read yet")
                              : !m.reader ? tr("no card reader")
                              : !m.card   ? tr("no smart card in the reader (or one without PIV)")
                                          : tr("a PIV card is in the reader"));
    m_pinTries->setText(card ? triesText(m.pinTries, false) : QString());
    m_pukTries->setText(card ? triesText(m.pukTries, true) : QString());
    m_keyAlg->setText(card ? (m.keyAlg ? algText(m.keyAlg) : tr("the card does not say")) : QString());
    QString warning;
    if (card && m.keyDefault == proto::KeyDefault::Yes)
        warning = tr("The management key is still the factory default: anyone who holds the card can replace its "
                     "keys. Change it with yubico-piv-tool (set-mgm-key).");
    else if (card && m.keyDefault == proto::KeyDefault::Unknown)
        warning = tr("This card does not say whether its management key is still the factory default. If it was "
                     "never changed, anyone who holds the card can replace its keys: change it with yubico-piv-tool "
                     "(set-mgm-key).");
    m_warning->setText(warning);
    m_warning->setVisible(!warning.isEmpty());

    const uint8_t selected =
            m_table->currentItem() ? static_cast<uint8_t>(m_table->currentItem()->data(0, kSlotRole).toUInt()) : 0;
    {
        const QSignalBlocker blocker(m_table);
        m_table->clear();
        for (const proto::CardSlot &s : m.cardSlots) {
            QStringList users;
            if (s.usedBy & proto::kUsedByVault) {
                const auto it = std::ranges::find_if(m_custodies, [&](const Custody &c) {
                    return c.type == proto::kCustodyPiv && c.slot == s.slot;
                });
                users.append(it != m_custodies.end() && !it->label.isEmpty() ? tr("your vault (“%1”)").arg(it->label)
                                                                             : tr("your vault"));
            }
            if (s.usedBy & proto::kUsedBySsh)
                users.append(tr("the SSH agent"));
            auto *item =
                    new QTreeWidgetItem(m_table,
                                        { slotText(s.slot), purposeText(s.slot), s.alg ? algText(s.alg) : tr("empty"),
                                          users.join(QStringLiteral(", ")) });
            item->setData(0, kSlotRole, s.slot);
            if (s.slot == selected)
                m_table->setCurrentItem(item);
        }
    }
    for (int c = 0; c < 3; ++c)
        m_table->resizeColumnToContents(c);
    m_changePin->setEnabled(card && !m_busy && m.pinTries != 0);
    m_unblock->setEnabled(card && !m_busy && m.pukTries != 0);
    m_changePuk->setEnabled(card && !m_busy && m.pukTries != 0);
    m_read->setEnabled(!m_busy);
    selectionChanged();
}

void CardDialog::selectionChanged()
{
    const QTreeWidgetItem *item = m_table->currentItem();
    const uint8_t slot = item ? static_cast<uint8_t>(item->data(0, kSlotRole).toUInt()) : 0;
    const auto s =
            std::ranges::find_if(m_machine.cardSlots, [slot](const proto::CardSlot &c) { return c.slot == slot; });
    // Retired, empty and not the vault's: the only slots the core generates in.
    const bool free = s != m_machine.cardSlots.end() && proto::retiredCardSlot(slot) && s->alg == 0
            && !(s->usedBy & proto::kUsedByVault);
    m_generate->setEnabled(free && !m_busy);
}

} // namespace bsecret::manager
