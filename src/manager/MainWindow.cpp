// SPDX-License-Identifier: GPL-3.0-or-later
#include "MainWindow.hpp"

#include "Connection.hpp"

#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QDateTime>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QMenu>
#include <QMessageBox>
#include <QMimeData>
#include <QPushButton>
#include <QSplitter>
#include <QStackedWidget>
#include <QStatusBar>
#include <QTimer>
#include <QToolBar>
#include <QTreeView>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <set>
#include <unistd.h>

namespace bsecret::manager {

namespace {

constexpr int kPollMs = 2000; // Status while shown: the view empties itself when the vault locks
constexpr int kClipboardMs = 30000; // a copied secret leaves the clipboard after this
constexpr int kSectionKind = Qt::UserRole + 1; // 0 all, 1 group, 2 program
constexpr int kSectionValue = Qt::UserRole + 2;

// The manager's own owner id: what the broker will call it ("exe:" and the kernel's path of this executable).
QString ownOwner()
{
    char path[4096];
    const ssize_t n = ::readlink("/proc/self/exe", path, sizeof(path) - 1);
    if (n <= 0)
        return QStringLiteral("exe:/usr/bin/bsecret-manager");
    return QStringLiteral("exe:") + QString::fromUtf8(path, static_cast<qsizetype>(n));
}

std::string utf8(const QString &s)
{
    return s.toStdString();
}

QString errorText(const Error &e)
{
    switch (e.code) {
    case Errc::Policy:
        return MainWindow::tr("B.Secret refused (cancelled, denied, or not allowed for this program).");
    case Errc::NotFound:
        return MainWindow::tr("The entry no longer exists.");
    case Errc::Malformed:
        return MainWindow::tr("B.Secret did not accept it (a field too long, or two attributes with one name).");
    case Errc::TooLarge:
        return MainWindow::tr("Too large.");
    case Errc::Transport:
        return MainWindow::tr("The connection to B.Secret was lost.");
    default:
        return MainWindow::tr("B.Secret answered with error %1.").arg(static_cast<int>(e.code));
    }
}

bool isText(const Item &i)
{
    return i.contentType.isEmpty() || i.contentType.startsWith(QLatin1String("text/"));
}

QString plain(const QString &s)
{
    return s; // QLabels below are Qt::PlainText: no markup from another program's data
}

QLabel *plainLabel()
{
    auto *l = new QLabel;
    l->setTextFormat(Qt::PlainText);
    l->setWordWrap(true);
    l->setTextInteractionFlags(Qt::TextSelectableByMouse);
    return l;
}

} // namespace

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent),
      m_connection(new Connection(this)),
      m_model(new EntryModel(ownOwner(), this)),
      m_filter(new EntryFilter(this))
{
    m_confirm = [this](const QString &title, const QString &text) {
        return QMessageBox::question(this, title, text, QMessageBox::Yes | QMessageBox::No, QMessageBox::No)
                == QMessageBox::Yes;
    };
    m_editEntry = [this](const EntryFields &initial, bool editing) -> std::optional<EntryFields> {
        EntryDialog dialog(m_model->personal(), programs(), groups(), initial, editing, this);
        if (dialog.exec() != QDialog::Accepted)
            return std::nullopt;
        return dialog.fields();
    };
    m_askName = [this](const QString &title, const QString &label, const QString &initial) {
        return QInputDialog::getText(this, title, label, QLineEdit::Normal, initial).trimmed();
    };
    m_editCustodies = [this](const QList<Custody> &current, const Machine &machine) -> std::optional<QList<Choice>> {
        CustodyDialog dialog(
                current, machine,
                [this](uint8_t slot, std::function<void(const QString &)> done) { generateKey(slot, std::move(done)); },
                this);
        if (dialog.exec() != QDialog::Accepted || !dialog.changed())
            return std::nullopt;
        return dialog.choices();
    };
    buildUi();
    connect(m_connection, &Connection::closed, this, [this] {
        clear();
        showPage(tr("B.Secret is gone"), tr("The connection to B.Secret was lost (the session's B.Secret stopped)."));
    });
}

MainWindow::~MainWindow()
{
    if (QApplication::clipboard()->ownsClipboard())
        QApplication::clipboard()->clear();
}

void MainWindow::buildUi()
{
    setWindowTitle(tr("B.Secret"));
    resize(980, 620);

    auto *toolbar = addToolBar(tr("Actions"));
    toolbar->setMovable(false);
    toolbar->setToolButtonStyle(Qt::ToolButtonTextBesideIcon); // the theme's icons where it has them
    m_newEntry = toolbar->addAction(QIcon::fromTheme(QStringLiteral("list-add")), tr("New entry"), this,
                                    &MainWindow::newEntry);
    m_newEntry->setShortcut(QKeySequence::New);
    m_newGroup = toolbar->addAction(QIcon::fromTheme(QStringLiteral("folder-new")), tr("New group"), this,
                                    &MainWindow::newGroup);
    m_edit = toolbar->addAction(QIcon::fromTheme(QStringLiteral("document-edit")), tr("Edit"), this,
                                &MainWindow::editEntry);
    m_edit->setShortcut(Qt::Key_F2);
    m_delete = toolbar->addAction(QIcon::fromTheme(QStringLiteral("edit-delete")), tr("Delete"), this,
                                  &MainWindow::deleteSelected);
    m_delete->setShortcut(QKeySequence::Delete);
    toolbar->addSeparator();
    m_lock = toolbar->addAction(QIcon::fromTheme(QStringLiteral("object-locked")), tr("Lock"), this, &MainWindow::lock);
    m_lock->setShortcut(Qt::CTRL | Qt::Key_L);
    m_custodies = toolbar->addAction(QIcon::fromTheme(QStringLiteral("dialog-password")), tr("Custodies"), this,
                                     &MainWindow::editCustodies);
    m_custodies->setToolTip(tr("What opens your vault: cards, TPM, passphrase, recovery key"));
    m_custodies->setEnabled(false);
    m_card = toolbar->addAction(QIcon::fromTheme(QStringLiteral("auth-sim")), tr("Card"), this, &MainWindow::showCard);
    m_card->setToolTip(tr("The smart card: its PIN and PUK, its keys, a new key"));
    m_card->setEnabled(false);
    m_sso = toolbar->addAction(tr("Single sign-on"));
    m_sso->setCheckable(true);
    m_sso->setToolTip(tr("Let programs started from the applications menu fetch the secrets you allowed “always” "
                         "without asking"));
    connect(m_sso, &QAction::triggered, this, [this](bool on) {
        m_connection->call(proto::SsoRequest{ on }, [this](const Result<proto::DecodedReply> &r) {
            if (!r || r->status)
                showError(tr("Single sign-on"), r ? *r->status : r.error());
            refreshStatus(false);
        });
    });
    m_refresh = new QAction(tr("Refresh"), this);
    m_refresh->setShortcut(QKeySequence::Refresh);
    connect(m_refresh, &QAction::triggered, this, [this] {
        if (m_loaded)
            list(0, 0, {}); // what programs stored meanwhile
        refreshStatus(true);
    });
    addAction(m_refresh);
    auto *copy = new QAction(tr("Copy secret"), this);
    copy->setShortcut(QKeySequence::Copy);
    connect(copy, &QAction::triggered, this, &MainWindow::copyValue);
    addAction(copy);

    auto *spacer = new QWidget;
    spacer->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    toolbar->addWidget(spacer);
    m_search = new QLineEdit;
    m_search->setPlaceholderText(tr("Search"));
    m_search->setClearButtonEnabled(true);
    m_search->setMaximumWidth(260);
    toolbar->addWidget(m_search);
    connect(m_search, &QLineEdit::textChanged, m_filter, &EntryFilter::setText);

    m_sections = new QTreeWidget;
    m_sections->setHeaderHidden(true);
    m_sections->setRootIsDecorated(false);
    m_sections->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_sections, &QTreeWidget::itemSelectionChanged, this, &MainWindow::sectionChanged);
    connect(m_sections, &QTreeWidget::customContextMenuRequested, this, &MainWindow::sectionMenu);

    m_filter->setSourceModel(m_model);
    m_filter->setSortRole(Qt::EditRole);
    m_filter->setSortCaseSensitivity(Qt::CaseInsensitive);
    m_table = new QTreeView;
    m_table->setModel(m_filter);
    m_table->setRootIsDecorated(false);
    m_table->setUniformRowHeights(true);
    m_table->setSortingEnabled(true);
    m_table->sortByColumn(EntryModel::Label, Qt::AscendingOrder);
    m_table->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_table->setContextMenuPolicy(Qt::CustomContextMenu);
    m_table->header()->setStretchLastSection(false);
    m_table->header()->setSectionResizeMode(EntryModel::Label, QHeaderView::Stretch);
    for (int column : { EntryModel::Program, EntryModel::Group, EntryModel::Modified })
        m_table->header()->setSectionResizeMode(column, QHeaderView::ResizeToContents);
    connect(m_table->selectionModel(), &QItemSelectionModel::selectionChanged, this, &MainWindow::selectionChanged);
    connect(m_table, &QTreeView::doubleClicked, this, &MainWindow::editEntry);
    connect(m_table, &QTreeView::customContextMenuRequested, this, &MainWindow::tableMenu);

    m_details = new QWidget;
    auto *form = new QFormLayout;
    m_detailLabel = plainLabel();
    m_detailProgram = plainLabel();
    m_detailGroup = plainLabel();
    m_detailAttributes = plainLabel();
    m_detailTimes = plainLabel();
    m_detailAlways = plainLabel();
    m_unmark = new QPushButton(tr("Ask again"));
    m_unmark->setToolTip(tr("Remove “always”: the program asks for consent again"));
    connect(m_unmark, &QPushButton::clicked, this, &MainWindow::unmarkSelected);
    auto *alwaysRow = new QHBoxLayout;
    alwaysRow->addWidget(m_detailAlways, 1);
    alwaysRow->addWidget(m_unmark);
    m_value = new QLineEdit;
    m_value->setReadOnly(true);
    m_value->setEchoMode(QLineEdit::Password);
    m_value->setPlaceholderText(QStringLiteral("••••••••"));
    m_show = new QPushButton(tr("Show"));
    m_show->setCheckable(true);
    m_copy = new QPushButton(tr("Copy"));
    connect(m_show, &QPushButton::toggled, this, [this](bool on) {
        if (on)
            showValue();
        else {
            m_value->clear();
            m_value->setEchoMode(QLineEdit::Password);
            m_show->setText(tr("Show"));
        }
    });
    connect(m_copy, &QPushButton::clicked, this, &MainWindow::copyValue);
    auto *valueRow = new QHBoxLayout;
    valueRow->addWidget(m_value, 1);
    valueRow->addWidget(m_show);
    valueRow->addWidget(m_copy);
    form->addRow(tr("Label:"), m_detailLabel);
    form->addRow(tr("Belongs to:"), m_detailProgram);
    form->addRow(tr("Group:"), m_detailGroup);
    form->addRow(tr("Secret:"), valueRow);
    form->addRow(tr("Attributes:"), m_detailAttributes);
    form->addRow(tr("Changed:"), m_detailTimes);
    form->addRow(tr("Single sign-on:"), alwaysRow);
    m_details->setLayout(form);
    m_details->setEnabled(false);

    auto *right = new QSplitter(Qt::Vertical);
    right->addWidget(m_table);
    right->addWidget(m_details);
    right->setStretchFactor(0, 3);
    right->setStretchFactor(1, 1);
    auto *split = new QSplitter;
    split->addWidget(m_sections);
    split->addWidget(right);
    split->setStretchFactor(1, 1);
    split->setSizes({ 220, 760 });

    auto *page = new QWidget;
    m_pageTitle = new QLabel;
    m_pageTitle->setTextFormat(Qt::PlainText);
    QFont big = m_pageTitle->font();
    big.setPointSizeF(big.pointSizeF() * 1.4);
    big.setBold(true);
    m_pageTitle->setFont(big);
    m_pageText = plainLabel();
    m_pageText->setFixedWidth(520); // a wrapped label under centred alignment would shrink to one word
    m_pageText->setAlignment(Qt::AlignHCenter);
    m_pageButton = new QPushButton;
    connect(m_pageButton, &QPushButton::clicked, this, [this] {
        if (m_pageAction)
            m_pageAction();
    });
    auto *pageLayout = new QVBoxLayout(page);
    pageLayout->addStretch();
    pageLayout->addWidget(m_pageTitle, 0, Qt::AlignHCenter);
    pageLayout->addWidget(m_pageText, 0, Qt::AlignHCenter);
    pageLayout->addWidget(m_pageButton, 0, Qt::AlignHCenter);
    pageLayout->addStretch();

    m_setup = new SetupPage;
    connect(m_setup, &SetupPage::create, this, &MainWindow::enrol);
    connect(m_setup, &SetupPage::lookAgain, this,
            [this] { lookAtCard([this](const Machine &m) { m_setup->setMachine(m); }); });
    connect(m_setup, &SetupPage::generate, this, [this](uint8_t slot) {
        m_setup->setBusy(true);
        generateKey(slot, [this](const QString &error) {
            m_setup->setBusy(false);
            if (!error.isEmpty())
                statusBar()->showMessage(tr("No key was generated: %1").arg(error), 8000);
            lookAtCard([this](const Machine &m) { m_setup->setMachine(m); });
        });
    });

    m_pages = new QStackedWidget;
    m_pages->addWidget(split);
    m_pages->addWidget(page);
    m_pages->addWidget(m_setup);
    setCentralWidget(m_pages);

    m_poll = new QTimer(this);
    m_poll->setInterval(kPollMs);
    connect(m_poll, &QTimer::timeout, this, &MainWindow::poll);
    m_clipboard = new QTimer(this);
    m_clipboard->setSingleShot(true);
    m_clipboard->setInterval(kClipboardMs);
    connect(m_clipboard, &QTimer::timeout, this, [] {
        if (QApplication::clipboard()->ownsClipboard())
            QApplication::clipboard()->clear();
    });
    showPage(tr("B.Secret"), tr("Connecting…"));
}

bool MainWindow::start()
{
    if (!m_connection->open()) {
        showPage(tr("B.Secret is not running"),
                 tr("This session has no B.Secret to talk to. B.QS starts it; outside B.QS it is not available yet."),
                 tr("Try again"), [this] {
                     if (m_connection->open())
                         refreshStatus(true);
                 });
        return false;
    }
    refreshStatus(true);
    m_poll->start();
    return true;
}

void MainWindow::showPage(const QString &title, const QString &text, const QString &button,
                          std::function<void()> action)
{
    m_pageTitle->setText(title);
    m_pageText->setText(text);
    // A layout honours no height-for-width of a widget added with an alignment: give it the wrapped height.
    m_pageText->setMinimumHeight(m_pageText->heightForWidth(m_pageText->width()));
    m_pageButton->setText(button);
    m_pageButton->setVisible(!button.isEmpty());
    m_pageAction = std::move(action);
    m_pages->setCurrentIndex(1);
    for (QAction *a : { m_newEntry, m_newGroup, m_edit, m_delete, m_custodies })
        a->setEnabled(false);
}

// No vault yet: the setup page, with what the card holds (read without a PIN) and whether there is a TPM.
void MainWindow::showSetup()
{
    m_pages->setCurrentWidget(m_setup);
    for (QAction *a : { m_newEntry, m_newGroup, m_edit, m_delete, m_custodies })
        a->setEnabled(false);
    lookAtCard([this](const Machine &m) { m_setup->setMachine(m); });
}

bool MainWindow::showsSetup() const
{
    return m_pages->currentWidget() == m_setup;
}

void MainWindow::lookAtCard(std::function<void(const Machine &)> use)
{
    m_connection->call(proto::CardInfoRequest{}, [this, use = std::move(use)](const Result<proto::DecodedReply> &r) {
        Machine m;
        m.tpm = m_status.tpm;
        if (r && !r->status)
            m = machineFrom(std::get<proto::CardInfoReply>(r->body), m_status.tpm);
        use(m);
    });
}

// Enrol with the setup page's choices: B.QS confirms them, asks for a TPM PIN or a passphrase and shows the recovery
// key; the window then opens the vault (and B.QS asks for the manager's access).
void MainWindow::enrol()
{
    const QList<Custody> wanted = m_setup->wanted();
    if (wanted.isEmpty())
        return;
    std::vector<std::string> labels;
    labels.reserve(static_cast<size_t>(wanted.size()));
    proto::EnrolRequest r;
    for (const Custody &c : wanted) {
        labels.push_back(utf8(c.label));
        r.recipients.push_back({ c.type, c.slot, labels.back() });
    }
    m_setup->setBusy(true);
    statusBar()->showMessage(tr("Answer B.Secret's questions to create your vault."));
    m_connection->call(r, [this](const Result<proto::DecodedReply> &reply) {
        m_setup->setBusy(false);
        if (!reply || reply->status)
            return showError(tr("The vault was not created"), reply ? *reply->status : reply.error());
        statusBar()->showMessage(tr("Your vault is created."), 5000);
        refreshStatus(true);
    });
}

void MainWindow::generateKey(uint8_t slot, std::function<void(const QString &error)> done)
{
    statusBar()->showMessage(tr("Answer B.Secret's question for the card's management key."));
    m_connection->call(proto::CardGenerateRequest{ slot },
                       [this, done = std::move(done)](const Result<proto::DecodedReply> &r) {
                           if (!r || r->status)
                               return done(cardErrorText(r ? *r->status : r.error()));
                           statusBar()->showMessage(tr("A new key is on the card."), 5000);
                           done({});
                       });
}

// One card dialog at a time; it reads the card at once (CardInfo: no PIN, a few seconds).
void MainWindow::showCard()
{
    if (m_cardDialog) {
        m_cardDialog->raise();
        return;
    }
    m_cardDialog = new CardDialog(m_connection, m_status.list, this);
    m_cardDialog->setAttribute(Qt::WA_DeleteOnClose);
    connect(m_cardDialog, &CardDialog::generated, this, [this] {
        if (showsSetup())
            lookAtCard([this](const Machine &m) { m_setup->setMachine(m); });
    });
    m_cardDialog->open();
}

void MainWindow::editCustodies()
{
    lookAtCard([this](const Machine &machine) {
        if (const auto wanted = m_editCustodies ? m_editCustodies(m_status.list, machine) : std::nullopt)
            setCustodies(*wanted);
    });
}

// CustodySet: B.QS lists the change and asks for whatever it needs; one commit, or nothing.
void MainWindow::setCustodies(const QList<Choice> &wanted)
{
    std::vector<std::string> labels;
    labels.reserve(static_cast<size_t>(wanted.size()));
    proto::CustodySetRequest r;
    for (const Choice &c : wanted) {
        if (c.keep >= 0) {
            r.items.push_back({ proto::kCustodyKeep, static_cast<uint8_t>(c.keep), 0, {} });
            continue;
        }
        labels.push_back(utf8(c.custody.label));
        r.items.push_back({ c.custody.type, 0, c.custody.slot, labels.back() });
    }
    statusBar()->showMessage(tr("Answer B.Secret's questions to change your custodies."));
    m_connection->call(r, [this](const Result<proto::DecodedReply> &reply) {
        if (!reply || reply->status)
            showError(tr("The custodies were not changed"), reply ? *reply->status : reply.error());
        else
            statusBar()->showMessage(tr("Your custodies are changed."), 5000);
        refreshStatus(false);
    });
}

bool MainWindow::showsEntries() const
{
    return m_pages->currentIndex() == 0;
}

QString MainWindow::pageText() const
{
    return m_pageTitle->text() + QLatin1Char('\n') + m_pageText->text();
}

void MainWindow::showError(const QString &what, const Error &error)
{
    statusBar()->showMessage(what + QStringLiteral(": ") + errorText(error), 8000);
}

void MainWindow::refreshStatus(bool openIfClosed)
{
    m_connection->call(proto::StatusRequest{}, [this, openIfClosed](const Result<proto::DecodedReply> &r) {
        if (!r || r->status)
            return showError(tr("Status"), r ? *r->status : r.error());
        const auto &s = std::get<proto::StatusReply>(r->body);
        // A poll replaces the page only when the vault's state changed: a refusal or an error stays in view.
        const bool changed =
                !m_status.reached || s.locked != m_status.locked || s.custodies.empty() != m_status.custodies.isEmpty();
        m_status.reached = true;
        m_card->setEnabled(true);
        m_status.locked = s.locked;
        m_status.sso = s.sso;
        m_status.tpm = s.tpm;
        m_status.custodies.clear();
        m_status.list.clear();
        for (const proto::CustodyInfo &c : s.custodies) {
            const Custody custody{ c.type, c.slot,
                                   QString::fromUtf8(c.label.data(), static_cast<qsizetype>(c.label.size())) };
            m_status.list.append(custody);
            m_status.custodies.append(custodyText(custody));
        }
        m_sso->setChecked(s.sso);
        m_sso->setEnabled(!s.custodies.empty());
        m_lock->setEnabled(!s.locked && !s.custodies.empty());
        updateStatusBar();
        if (s.custodies.empty()) {
            clear();
            if (!showsSetup())
                showSetup();
            return;
        }
        if (s.locked && m_loaded)
            clear();
        if (!m_loaded) {
            if (openIfClosed)
                return open();
            if (!changed)
                return;
            showPage(s.locked ? tr("Your secrets are locked") : tr("Your secrets are closed to the manager"),
                     s.locked ? tr("Unlock them with your card (or another custody) to see and change them here.")
                              : tr("B.Secret asks you once before the manager may see them."),
                     s.locked ? tr("Unlock") : tr("Open"), [this] { open(); });
        }
    });
}

void MainWindow::poll()
{
    if (!isVisible() || m_connection->busy() || !m_connection->isOpen())
        return;
    refreshStatus(false);
}

// The listing unlocks (B.QS asks for the card) and asks for the manager's access (B.QS's prompt), both once.
void MainWindow::open()
{
    if (m_opening)
        return;
    m_opening = true;
    showPage(tr("Waiting for B.Secret"), tr("Answer B.Secret's questions to open your secrets."));
    list(0, 0, {});
}

void MainWindow::list(uint32_t from, uint64_t epoch, QList<Item> soFar)
{
    m_connection->call(
            proto::ManagerListRequest{ from },
            [this, from, epoch, soFar = std::move(soFar)](const Result<proto::DecodedReply> &r) mutable {
                if (!r || r->status) {
                    m_opening = false;
                    const Error e = r ? *r->status : r.error();
                    if (e.code == Errc::Policy && !m_loaded)
                        return showPage(
                                tr("The manager was not let in"),
                                tr("B.Secret opens to the manager only when B.QS started it from the applications "
                                   "menu, nothing has tampered with it, and you allowed it in B.Secret's prompt."),
                                tr("Try again"), [this] { open(); });
                    showError(tr("Listing"), e);
                    if (!m_loaded)
                        showPage(tr("Could not list your secrets"), errorText(e), tr("Try again"), [this] { open(); });
                    return;
                }
                const auto &page = std::get<proto::ManagerListReply>(r->body);
                if (from != 0 && page.epoch != epoch)
                    return list(0, 0, {}); // the vault changed between replies: start again
                for (const proto::ManagerItem &i : page.items)
                    soFar.append(itemFrom(i));
                if (page.next < page.total)
                    return list(page.next, page.epoch, std::move(soFar));
                m_opening = false;
                loaded(std::move(soFar));
            });
}

void MainWindow::loaded(QList<Item> items)
{
    QList<Item> entries;
    m_markers.clear();
    for (Item &i : items) {
        if (isMarker(i) && i.owner == m_model->personal())
            m_markers.append(std::move(i));
        else
            entries.append(std::move(i));
    }
    const std::optional<proto::SecretId> keep =
            m_reselect ? m_reselect : (currentItem() ? std::optional(currentItem()->id) : std::nullopt);
    m_reselect.reset();
    m_model->setItems(std::move(entries));
    m_loaded = true;
    m_pages->setCurrentIndex(0);
    m_newEntry->setEnabled(true);
    m_newGroup->setEnabled(true);
    m_lock->setEnabled(true);
    m_custodies->setEnabled(true);
    rebuildSections();
    if (keep) {
        for (int row = 0; row < m_model->rowCount(); ++row) {
            if (m_model->items().at(row).id == *keep)
                selectRow(row);
        }
    }
    selectionChanged();
    updateStatusBar();
    refreshStatus(false);
}

void MainWindow::clear()
{
    m_value->clear();
    m_show->setChecked(false);
    m_model->setItems({});
    m_markers.clear();
    m_loaded = false;
    rebuildSections();
    if (QApplication::clipboard()->ownsClipboard())
        QApplication::clipboard()->clear();
}

QStringList MainWindow::groups() const
{
    std::set<QString> names;
    for (const Item &i : m_model->items())
        names.insert(i.collection);
    for (const Item &i : m_markers)
        names.insert(i.collection);
    QStringList out(names.begin(), names.end());
    out.sort(Qt::CaseInsensitive);
    return out;
}

QStringList MainWindow::programs() const
{
    std::set<QString> owners;
    for (const Item &i : m_model->items())
        owners.insert(i.owner);
    return { owners.begin(), owners.end() };
}

void MainWindow::rebuildSections()
{
    const QTreeWidgetItem *was = m_sections->currentItem();
    const int wasKind = was ? was->data(0, kSectionKind).toInt() : 0;
    const QString wasValue = was ? was->data(0, kSectionValue).toString() : QString();
    QSignalBlocker blocker(m_sections);
    m_sections->clear();
    auto *all = new QTreeWidgetItem(m_sections, { tr("All entries (%1)").arg(m_model->rowCount()) });
    all->setData(0, kSectionKind, 0);
    const auto header = [this](const QString &text) {
        auto *h = new QTreeWidgetItem(m_sections, { text });
        h->setFlags(Qt::ItemIsEnabled);
        QFont f = h->font(0);
        f.setBold(true);
        h->setFont(0, f);
        return h;
    };
    QTreeWidgetItem *select = all;
    const auto count = [this](auto pred) { return std::ranges::count_if(m_model->items(), pred); };
    QTreeWidgetItem *groupsHeader = header(tr("Groups"));
    for (const QString &g : groups()) {
        const auto n = count([&](const Item &i) { return i.collection == g; });
        auto *item = new QTreeWidgetItem(groupsHeader, { QStringLiteral("%1 (%2)").arg(g).arg(n) });
        item->setData(0, kSectionKind, 1);
        item->setData(0, kSectionValue, g);
        if (wasKind == 1 && wasValue == g)
            select = item;
    }
    QTreeWidgetItem *programsHeader = header(tr("Programs"));
    QStringList owners = programs();
    std::ranges::stable_partition(owners, [this](const QString &o) { return o == m_model->personal(); });
    for (const QString &o : owners) {
        const auto n = count([&](const Item &i) { return i.owner == o; });
        auto *item =
                new QTreeWidgetItem(programsHeader, { QStringLiteral("%1 (%2)").arg(m_model->programName(o)).arg(n) });
        item->setToolTip(0, programOf(o));
        item->setData(0, kSectionKind, 2);
        item->setData(0, kSectionValue, o);
        if (wasKind == 2 && wasValue == o)
            select = item;
    }
    m_sections->expandAll();
    m_sections->setCurrentItem(select);
    blocker.unblock();
    sectionChanged();
}

void MainWindow::sectionChanged()
{
    const QTreeWidgetItem *s = m_sections->currentItem();
    const int kind = s ? s->data(0, kSectionKind).toInt() : 0;
    const QString value = s ? s->data(0, kSectionValue).toString() : QString();
    m_filter->setSection(kind == 1           ? EntryFilter::Section::Group
                                 : kind == 2 ? EntryFilter::Section::Program
                                             : EntryFilter::Section::All,
                         value);
}

QList<const Item *> MainWindow::selectedItems() const
{
    QList<const Item *> out;
    for (const QModelIndex &index : m_table->selectionModel()->selectedRows())
        if (const Item *i = m_model->item(m_filter->mapToSource(index)))
            out.append(i);
    return out;
}

const Item *MainWindow::currentItem() const
{
    const auto selected = selectedItems();
    return selected.size() == 1 ? selected.first() : nullptr;
}

void MainWindow::selectRow(int sourceRow)
{
    const QModelIndex index = m_filter->mapFromSource(m_model->index(sourceRow, 0));
    if (index.isValid())
        m_table->selectionModel()->select(index, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
    m_table->setCurrentIndex(index);
}

void MainWindow::selectionChanged()
{
    m_show->setChecked(false);
    m_value->clear();
    const auto selected = selectedItems();
    const Item *i = selected.size() == 1 ? selected.first() : nullptr;
    m_edit->setEnabled(i != nullptr);
    m_delete->setEnabled(!selected.isEmpty());
    m_details->setEnabled(i != nullptr);
    if (!i) {
        for (QLabel *l :
             { m_detailLabel, m_detailProgram, m_detailGroup, m_detailAttributes, m_detailTimes, m_detailAlways })
            l->clear();
        m_unmark->hide();
        return;
    }
    m_detailLabel->setText(plain(i->label));
    m_detailProgram->setText(i->owner == m_model->personal() ? tr("Personal (only in this manager)")
                                                             : programOf(i->owner));
    m_detailGroup->setText(i->collection);
    QStringList attributes;
    for (const auto &[name, value] : i->attributes)
        attributes.append(name + QStringLiteral(" = ") + value);
    m_detailAttributes->setText(attributes.isEmpty() ? tr("none") : attributes.join(QLatin1Char('\n')));
    const QLocale locale;
    m_detailTimes->setText(
            tr("%1 (created %2)")
                    .arg(locale.toString(QDateTime::fromSecsSinceEpoch(i->modified), QLocale::ShortFormat),
                         locale.toString(QDateTime::fromSecsSinceEpoch(i->created), QLocale::ShortFormat)));
    m_detailAlways->setText(i->always ? tr("released to its program without asking") : tr("asks each time"));
    m_unmark->setVisible(i->always);
    const bool text = isText(*i);
    m_show->setEnabled(text);
    m_copy->setEnabled(text);
    m_value->setPlaceholderText(text ? QStringLiteral("••••••••") : tr("binary value (%1)").arg(i->contentType));
}

void MainWindow::updateStatusBar()
{
    QString text;
    if (!m_status.reached)
        text = tr("Not connected");
    else if (m_status.custodies.isEmpty())
        text = tr("No vault");
    else
        text = (m_status.locked ? tr("Locked") : tr("Unlocked")) + QStringLiteral(" · ")
                + tr("opens with %1").arg(m_status.custodies.join(QStringLiteral(", "))) + QStringLiteral(" · ")
                + (m_status.sso ? tr("single sign-on on") : tr("single sign-on off"));
    if (m_loaded)
        text += QStringLiteral(" · ") + tr("%n entries", nullptr, static_cast<int>(m_model->rowCount()));
    statusBar()->showMessage(text);
}

bool MainWindow::confirm(const QString &title, const QString &text)
{
    return m_confirm && m_confirm(title, text);
}

QString MainWindow::valueShown() const
{
    return m_value->text();
}

void MainWindow::fetchValue(const proto::SecretId &id, std::function<void(const QByteArray &)> use)
{
    m_connection->call(proto::ManagerGetRequest{ id },
                       [this, use = std::move(use)](const Result<proto::DecodedReply> &r) {
                           if (!r || r->status)
                               return showError(tr("Secret"), r ? *r->status : r.error());
                           const ByteView v = std::get<proto::GetReply>(r->body).value;
                           QByteArray value(reinterpret_cast<const char *>(v.data()), static_cast<qsizetype>(v.size()));
                           use(value);
                           value.fill('\0');
                       });
}

void MainWindow::showValue()
{
    const Item *i = currentItem();
    if (!i)
        return;
    const proto::SecretId id = i->id;
    fetchValue(id, [this, id](const QByteArray &value) {
        const Item *now = currentItem();
        if (!now || now->id != id || !m_show->isChecked())
            return;
        m_value->setText(QString::fromUtf8(value));
        m_value->setEchoMode(QLineEdit::Normal);
        m_show->setText(tr("Hide"));
    });
}

// The clipboard keeps it for kClipboardMs, marked for clipboard managers as a password not to keep in history.
void MainWindow::copyValue()
{
    const Item *i = currentItem();
    if (!i || !isText(*i))
        return;
    fetchValue(i->id, [this](const QByteArray &value) {
        auto *mime = new QMimeData;
        mime->setText(QString::fromUtf8(value));
        mime->setData(QStringLiteral("x-kde-passwordManagerHint"), QByteArrayLiteral("secret"));
        QApplication::clipboard()->setMimeData(mime);
        m_clipboard->start();
        statusBar()->showMessage(tr("Copied; the clipboard forgets it in %1 seconds.").arg(kClipboardMs / 1000), 5000);
    });
}

void MainWindow::put(const proto::SecretId &id, uint8_t mask, const EntryFields &f, const QString &contentType)
{
    const std::string owner = utf8(f.owner), collection = utf8(f.collection), label = utf8(f.label),
                      type = utf8(contentType);
    std::vector<std::string> names, values;
    for (const auto &[n, v] : f.attributes) {
        names.push_back(utf8(n));
        values.push_back(utf8(v));
    }
    proto::ManagerPutRequest r;
    r.id = id;
    r.mask = mask;
    r.owner = owner;
    r.collection = collection;
    r.label = label;
    for (size_t k = 0; k < names.size(); ++k)
        r.attributes.push_back({ names[k], values[k] });
    r.contentType = type;
    QByteArray value = f.value.value_or(QByteArray());
    r.value = ByteView(reinterpret_cast<const uint8_t *>(value.constData()), static_cast<size_t>(value.size()));
    m_connection->call(r, [this](const Result<proto::DecodedReply> &reply) {
        if (!reply || reply->status)
            return showError(tr("Saving"), reply ? *reply->status : reply.error());
        m_reselect = std::get<proto::StoreReply>(reply->body).id;
        list(0, 0, {});
    });
    value.fill('\0');
}

void MainWindow::newEntry()
{
    const QTreeWidgetItem *s = m_sections->currentItem();
    EntryFields initial;
    initial.owner = m_model->personal();
    initial.collection = QStringLiteral("default");
    if (s && s->data(0, kSectionKind).toInt() == 1)
        initial.collection = s->data(0, kSectionValue).toString();
    if (s && s->data(0, kSectionKind).toInt() == 2)
        initial.owner = s->data(0, kSectionValue).toString();
    const auto f = m_editEntry ? m_editEntry(initial, false) : std::nullopt;
    if (!f || !f->value)
        return;
    put({}, proto::kPutAll, *f, QStringLiteral("text/plain"));
}

void MainWindow::editEntry()
{
    const Item *i = currentItem();
    if (!i)
        return;
    const Item item = *i;
    const auto edit = [this, item](std::optional<QByteArray> value) {
        EntryFields initial{ item.owner, item.collection, item.label, item.attributes, std::move(value) };
        const auto f = m_editEntry ? m_editEntry(initial, true) : std::nullopt;
        if (initial.value)
            initial.value->fill('\0');
        if (!f)
            return;
        uint8_t mask = 0;
        if (f->owner != item.owner)
            mask |= proto::kPutOwner;
        if (f->collection != item.collection)
            mask |= proto::kPutCollection;
        if (f->label != item.label)
            mask |= proto::kPutLabel;
        if (f->attributes != item.attributes)
            mask |= proto::kPutAttributes;
        if (f->value)
            mask |= proto::kPutValue;
        if (mask)
            put(item.id, mask, *f, QStringLiteral("text/plain"));
    };
    if (!isText(item))
        return edit(std::nullopt); // a binary value is not shown as text; typing replaces it
    fetchValue(item.id, edit);
}

void MainWindow::deleteSelected()
{
    const auto selected = selectedItems();
    if (selected.isEmpty())
        return;
    QString text;
    if (selected.size() == 1) {
        const Item *i = selected.first();
        text = i->owner == m_model->personal()
                ? tr("Delete “%1”?").arg(i->label)
                : tr("Delete “%1”? %2 will no longer find it.").arg(i->label, programOf(i->owner));
    } else {
        text = tr("Delete %n entries? Their programs will no longer find them.", nullptr,
                  static_cast<int>(selected.size()));
    }
    if (!confirm(tr("Delete"), text))
        return;
    QList<proto::SecretId> ids;
    for (const Item *i : selected)
        ids.append(i->id);
    change(proto::ManagerAction::Delete, ids);
}

void MainWindow::unmarkSelected()
{
    QList<proto::SecretId> ids;
    for (const Item *i : selectedItems()) {
        if (i->always)
            ids.append(i->id);
    }
    if (!ids.isEmpty())
        change(proto::ManagerAction::Unmark, ids);
}

void MainWindow::moveSelected(const QString &group)
{
    QList<proto::SecretId> ids;
    bool programs = false;
    for (const Item *i : selectedItems()) {
        if (i->collection == group)
            continue;
        ids.append(i->id);
        programs |= i->owner != m_model->personal();
    }
    if (ids.isEmpty())
        return;
    if (programs
        && !confirm(tr("Move to “%1”").arg(group),
                    tr("Programs that look their secrets up by group may not find them in another group. Move?")))
        return;
    change(proto::ManagerAction::SetCollection, ids, group);
}

void MainWindow::change(proto::ManagerAction action, const QList<proto::SecretId> &ids, const QString &group)
{
    for (qsizetype at = 0; at < ids.size(); at += static_cast<qsizetype>(proto::kMaxManagerIds)) {
        const std::string collection = utf8(group);
        proto::ManagerChangeRequest r{ action, collection, {} };
        for (qsizetype k = at; k < std::min(ids.size(), at + static_cast<qsizetype>(proto::kMaxManagerIds)); ++k)
            r.ids.push_back(ids.at(k));
        m_connection->call(r, [this](const Result<proto::DecodedReply> &reply) {
            if (!reply || reply->status)
                showError(tr("Changing"), reply ? *reply->status : reply.error());
        });
    }
    list(0, 0, {});
}

QList<proto::SecretId> MainWindow::idsInGroup(const QString &group) const
{
    QList<proto::SecretId> ids;
    for (const Item &i : m_model->items()) {
        if (i.collection == group)
            ids.append(i.id);
    }
    for (const Item &i : m_markers) {
        if (i.collection == group)
            ids.append(i.id);
    }
    return ids;
}

void MainWindow::newGroup()
{
    const QString name = m_askName ? m_askName(tr("New group"), tr("Name:"), {}) : QString();
    if (name.isEmpty() || groups().contains(name))
        return;
    EntryFields f{ m_model->personal(), name, name, {}, QByteArray() };
    put({}, proto::kPutAll, f, QString::fromUtf8(kGroupMarker.data(), static_cast<qsizetype>(kGroupMarker.size())));
}

void MainWindow::renameGroup(const QString &group)
{
    const QString name = m_askName ? m_askName(tr("Rename group"), tr("Name:"), group) : QString();
    if (name.isEmpty() || name == group)
        return;
    const auto ids = idsInGroup(group);
    if (!ids.isEmpty())
        change(proto::ManagerAction::SetCollection, ids, name);
}

void MainWindow::deleteGroup(const QString &group)
{
    const auto ids = idsInGroup(group);
    const auto entries = std::ranges::count_if(m_model->items(), [&](const Item &i) { return i.collection == group; });
    if (ids.isEmpty()
        || !confirm(tr("Delete group"),
                    entries == 0 ? tr("Delete the empty group “%1”?").arg(group)
                                 : tr("Delete the group “%1” and its %n entries?", nullptr, static_cast<int>(entries))
                                           .arg(group)))
        return;
    change(proto::ManagerAction::Delete, ids);
}

void MainWindow::lock()
{
    m_connection->call(proto::LockRequest{}, [this](const Result<proto::DecodedReply> &r) {
        if (!r || r->status)
            return showError(tr("Lock"), r ? *r->status : r.error());
        clear();
        refreshStatus(false);
    });
}

void MainWindow::sectionMenu(const QPoint &at)
{
    const QTreeWidgetItem *s = m_sections->itemAt(at);
    QMenu menu;
    menu.addAction(m_newGroup);
    if (s && s->data(0, kSectionKind).toInt() == 1) {
        const QString group = s->data(0, kSectionValue).toString();
        menu.addAction(tr("Rename group…"), this, [this, group] { renameGroup(group); });
        menu.addAction(tr("Delete group…"), this, [this, group] { deleteGroup(group); });
    }
    menu.exec(m_sections->viewport()->mapToGlobal(at));
}

void MainWindow::tableMenu(const QPoint &at)
{
    const auto selected = selectedItems();
    if (selected.isEmpty())
        return;
    QMenu menu;
    if (selected.size() == 1) {
        menu.addAction(m_edit);
        menu.addAction(tr("Copy secret"), this, &MainWindow::copyValue);
    }
    QMenu *move = menu.addMenu(tr("Move to group"));
    for (const QString &g : groups())
        move->addAction(g, this, [this, g] { moveSelected(g); });
    if (std::ranges::any_of(selected, [](const Item *i) { return i->always; }))
        menu.addAction(tr("Ask again (remove “always”)"), this, &MainWindow::unmarkSelected);
    menu.addSeparator();
    menu.addAction(m_delete);
    menu.exec(m_table->viewport()->mapToGlobal(at));
}

} // namespace bsecret::manager
