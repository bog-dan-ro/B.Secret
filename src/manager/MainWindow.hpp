// SPDX-License-Identifier: GPL-3.0-or-later
// bsecret-manager's window (handoff 10, docs/manager.md): every program's entries by group and by program, the value
// on request (masked, shown, copied), and create / edit / delete / move / un-mark, lock and single sign-on. B.Secret
// asks the user once per manager process (B.QS's ManagerAccess prompt) before it lists anything. With no vault, the
// setup page creates one; the custodies dialog changes what opens it (stage 2); the card dialog shows the smart card and
// changes its PIN and PUK or generates a key (stage 3).
#pragma once

#include "Card.hpp"
#include "Custodies.hpp"
#include "EntryDialog.hpp"
#include "EntryModel.hpp"

#include <QMainWindow>
#include <QPointer>

#include <functional>
#include <optional>

class QAction;
class QLabel;
class QLineEdit;
class QPushButton;
class QStackedWidget;
class QTimer;
class QTreeView;
class QTreeWidget;
class QTreeWidgetItem;

namespace bsecret::manager {

class Connection;

class MainWindow : public QMainWindow
{
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

    // Connects and loads (B.QS asks for the card and for the manager's access first). False: B.Secret is not
    // running in this session; the window says so.
    bool start();

    // The modal questions, replaceable by tests: yes/no, the entry editor, a group name.
    using Confirm = std::function<bool(const QString &title, const QString &text)>;
    using EditEntry = std::function<std::optional<EntryFields>(const EntryFields &initial, bool editing)>;
    using AskName = std::function<QString(const QString &title, const QString &label, const QString &initial)>;
    void setConfirm(Confirm confirm) { m_confirm = std::move(confirm); }
    void setEditEntry(EditEntry edit) { m_editEntry = std::move(edit); }
    void setAskName(AskName ask) { m_askName = std::move(ask); }
    // The custodies dialog: the list wanted, or nothing (cancelled, or no change).
    using EditCustodies = std::function<std::optional<QList<Choice>>(const QList<Custody> &current, const Machine &)>;
    void setEditCustodies(EditCustodies edit) { m_editCustodies = std::move(edit); }

    // For tests and the status bar.
    EntryModel *model() const { return m_model; }
    QTreeView *table() const { return m_table; }
    QString valueShown() const;
    QStringList groups() const;
    QStringList programs() const;
    bool showsEntries() const;
    bool showsSetup() const;
    QString pageText() const;
    SetupPage *setupPage() const { return m_setup; }
    QList<Custody> custodies() const { return m_status.list; }

    // The actions, also reachable from the toolbar and the context menus.
    void newEntry();
    void editEntry();
    void deleteSelected();
    void unmarkSelected();
    void moveSelected(const QString &group);
    void showValue();
    void copyValue();
    void newGroup();
    void renameGroup(const QString &group);
    void deleteGroup(const QString &group);
    void lock();
    void selectRow(int sourceRow);
    void enrol(); // the setup page's choices: Enrol
    void editCustodies(); // the custodies dialog, then CustodySet
    void showCard(); // the card dialog
    CardDialog *cardDialog() const { return m_cardDialog; }
    // CardGenerate: a P-384 key in an empty retired slot; done gets an empty text, or what went wrong.
    void generateKey(uint8_t slot, std::function<void(const QString &error)> done);

private:
    struct Status
    {
        bool reached = false;
        bool locked = true;
        bool sso = false;
        QStringList custodies; // for people: "card 83 “work”", "recovery key", ...
        QList<Custody> list; // the same, as Status gave them
        bool tpm = false;
    };

    void buildUi();
    void refreshStatus(bool openIfClosed);
    void poll();
    void open();
    void list(uint32_t from, uint64_t epoch, QList<Item> soFar);
    void loaded(QList<Item> items);
    void clear();
    void showPage(const QString &title, const QString &text, const QString &button = {},
                  std::function<void()> action = {});
    void showError(const QString &what, const Error &error);
    void showSetup();
    void lookAtCard(std::function<void(const Machine &)> use);
    void setCustodies(const QList<Choice> &wanted);
    void rebuildSections();
    void sectionChanged();
    void selectionChanged();
    void updateStatusBar();
    QList<const Item *> selectedItems() const;
    const Item *currentItem() const;
    QList<proto::SecretId> idsInGroup(const QString &group) const;
    void change(proto::ManagerAction action, const QList<proto::SecretId> &ids, const QString &group = {});
    void put(const proto::SecretId &id, uint8_t mask, const EntryFields &f, const QString &contentType);
    void fetchValue(const proto::SecretId &id, std::function<void(const QByteArray &)> use);
    void sectionMenu(const QPoint &at);
    void tableMenu(const QPoint &at);
    bool confirm(const QString &title, const QString &text);

    Connection *m_connection = nullptr;
    EntryModel *m_model = nullptr;
    EntryFilter *m_filter = nullptr;
    QList<Item> m_markers; // empty groups
    Status m_status;
    bool m_loaded = false;
    bool m_opening = false;
    std::optional<proto::SecretId> m_reselect;

    QStackedWidget *m_pages = nullptr;
    SetupPage *m_setup = nullptr;
    QLabel *m_pageTitle = nullptr;
    QLabel *m_pageText = nullptr;
    QPushButton *m_pageButton = nullptr;
    std::function<void()> m_pageAction;
    QTreeWidget *m_sections = nullptr;
    QLineEdit *m_search = nullptr;
    QTreeView *m_table = nullptr;
    QWidget *m_details = nullptr;
    QLabel *m_detailLabel = nullptr;
    QLabel *m_detailProgram = nullptr;
    QLabel *m_detailGroup = nullptr;
    QLabel *m_detailAttributes = nullptr;
    QLabel *m_detailTimes = nullptr;
    QLabel *m_detailAlways = nullptr;
    QPushButton *m_unmark = nullptr;
    QLineEdit *m_value = nullptr;
    QPushButton *m_show = nullptr;
    QPushButton *m_copy = nullptr;
    QAction *m_newEntry = nullptr;
    QAction *m_newGroup = nullptr;
    QAction *m_edit = nullptr;
    QAction *m_delete = nullptr;
    QAction *m_lock = nullptr;
    QAction *m_sso = nullptr;
    QAction *m_custodies = nullptr;
    QAction *m_card = nullptr;
    QPointer<CardDialog> m_cardDialog;
    QAction *m_refresh = nullptr;
    QTimer *m_poll = nullptr;
    QTimer *m_clipboard = nullptr;

    Confirm m_confirm;
    EditEntry m_editEntry;
    AskName m_askName;
    EditCustodies m_editCustodies;
};

} // namespace bsecret::manager
