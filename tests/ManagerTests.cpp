// SPDX-License-Identifier: GPL-3.0-or-later
// bsecret-manager's window (handoff 10, docs/manager.md) against a fake broker: a SOCK_SEQPACKET socket at
// $XDG_RUNTIME_DIR/bsecret/socket serving the native protocol from a small vault in memory. Offscreen; the window's
// modal questions are answered by the tests' hooks. Renders land in the build tree (manager-*.png) for review.
#define DOCTEST_CONFIG_IMPLEMENT
#include "manager/Card.hpp"
#include "manager/Connection.hpp"
#include "manager/Custodies.hpp"
#include "manager/EntryDialog.hpp"
#include "manager/MainWindow.hpp"
#include "vault/Vault.hpp"

#include <doctest/doctest.h>

#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QElapsedTimer>
#include <QLabel>
#include <QLineEdit>
#include <QMimeData>
#include <QPushButton>
#include <QTreeView>
#include <QTreeWidget>

#include <atomic>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>

using namespace bsecret;
using namespace bsecret::proto;
using namespace bsecret::manager;

namespace {

bool waitFor(const std::function<bool()> &done, int ms = 3000)
{
    QElapsedTimer t;
    t.start();
    while (!done() && t.elapsed() < ms)
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    return done();
}

std::string str(std::string_view s)
{
    return std::string(s);
}

struct FakeEntry
{
    SecretId id{};
    std::string owner, collection, label, contentType, value;
    std::vector<std::pair<std::string, std::string>> attributes;
    uint32_t policy = 0;
};

// A custody as the fake broker keeps it (Status) or receives it (Enrol, CustodySet).
struct FakeCustody
{
    uint16_t type = 0;
    uint8_t slot = 0;
    std::string label;
    bool operator==(const FakeCustody &) const = default;
};

// What the fake broker received, for the checks.
struct Received
{
    Op op{};
    uint8_t mask = 0;
    ManagerAction action{};
    std::string owner, collection, label, contentType, value;
    std::vector<SecretId> ids;
    std::vector<FakeCustody> custodies; // Enrol, CustodySet: what was asked for (type 0: keep, slot = the index)
    CardAction cardAction{}; // CardPin
    uint8_t slot = 0; // CardGenerate
};

// The native protocol from a vault in memory: Status, Lock, Sso, the four manager operations, Enrol, CustodySet and
// the card's CardInfo, CardPin and CardGenerate.
class FakeBroker
{
public:
    FakeBroker()
    {
        char tmpl[] = "/tmp/bsecret-manager-test-XXXXXX";
        REQUIRE(mkdtemp(tmpl));
        m_dir = tmpl;
        std::filesystem::create_directory(m_dir + "/bsecret");
        setenv("XDG_RUNTIME_DIR", m_dir.c_str(), 1);
        m_listen = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        sockaddr_un a{};
        a.sun_family = AF_UNIX;
        const std::string path = m_dir + "/bsecret/socket";
        std::memcpy(a.sun_path, path.c_str(), path.size() + 1);
        REQUIRE(::bind(m_listen, reinterpret_cast<sockaddr *>(&a), sizeof(a)) == 0);
        REQUIRE(::listen(m_listen, 4) == 0);
        m_thread = std::thread([this] { serve(); });
    }
    ~FakeBroker()
    {
        ::shutdown(m_listen, SHUT_RDWR);
        if (m_client >= 0)
            ::shutdown(m_client, SHUT_RDWR);
        m_thread.join();
        ::close(m_listen);
        std::filesystem::remove_all(m_dir);
    }

    std::mutex mutex;
    bool locked = false;
    bool noVault = false;
    bool sso = false;
    bool refuseList = false; // the gate or the user said no
    bool tpm = false;
    bool cardReader = true;
    bool cardPresent = true;
    int16_t pinTries = 5, pukTries = 3;
    KeyDefault keyDefault = KeyDefault::Unknown;
    std::vector<CardSlot> cardSlots{ { 0x83, 0x14 } };
    std::optional<Error> cardError; // what CardPin and CardGenerate answer, if set
    std::vector<FakeCustody> custodies{ { kCustodyPiv, 0x83, "work card" }, { kCustodyRecovery, 0, {} } };
    std::vector<FakeEntry> entries;
    std::vector<Received> received;

    SecretId add(std::string owner, std::string collection, std::string label, std::string value,
                 std::string contentType = "text/plain", uint32_t policy = 0)
    {
        std::lock_guard lock(mutex);
        FakeEntry e;
        e.id = nextId();
        e.owner = std::move(owner);
        e.collection = std::move(collection);
        e.label = std::move(label);
        e.value = std::move(value);
        e.contentType = std::move(contentType);
        e.policy = policy;
        entries.push_back(e);
        return e.id;
    }
    std::vector<Received> got(Op op)
    {
        std::lock_guard lock(mutex);
        std::vector<Received> out;
        for (const Received &r : received) {
            if (r.op == op)
                out.push_back(r);
        }
        return out;
    }

private:
    SecretId nextId()
    {
        SecretId id{};
        id[0] = ++m_ids;
        return id;
    }
    void serve()
    {
        m_client = ::accept4(m_listen, nullptr, nullptr, SOCK_CLOEXEC);
        if (m_client < 0)
            return;
        std::vector<uint8_t> in(kMaxMessage), out(kMaxMessage);
        for (;;) {
            const ssize_t n = ::recv(m_client, in.data(), in.size(), 0);
            if (n <= 0)
                return;
            auto request = decodeRequest(ByteView(in.data(), static_cast<size_t>(n)));
            if (!request)
                return;
            Result<ByteView> reply = fail(Errc::Unsupported);
            {
                std::lock_guard lock(mutex);
                reply = answer(request->header, request->request, out);
            }
            if (!reply)
                std::fprintf(stderr, "fake broker: cannot answer op %u: %d\n", request->header.type,
                             static_cast<int>(reply.error().code));
            if (!reply || ::send(m_client, reply->data(), reply->size(), MSG_NOSIGNAL) < 0)
                return;
        }
    }
    FakeEntry *find(const SecretId &id)
    {
        const auto it = std::ranges::find_if(entries, [&](const FakeEntry &e) { return e.id == id; });
        return it == entries.end() ? nullptr : &*it;
    }
    Result<ByteView> answer(const Header &h, const Request &request, std::span<uint8_t> out)
    {
        const Op op = opOf(request);
        Received r;
        r.op = op;
        const auto error = [&](Errc e) { return encodeError(out, op, h.id, { e }); };
        if (std::holds_alternative<StatusRequest>(request)) {
            StatusReply s{ locked, {}, sso, tpm };
            if (!noVault) {
                for (const FakeCustody &c : custodies)
                    s.custodies.push_back({ c.type, c.slot, c.label });
            }
            return encodeReply(out, op, h.id, s);
        }
        if (std::holds_alternative<CardInfoRequest>(request)) {
            received.push_back(r);
            return encodeReply(out, op, h.id,
                               CardInfoReply{ cardReader, cardPresent, pinTries, pukTries, 0x03, keyDefault,
                                              cardPresent ? cardSlots : std::vector<CardSlot>{} });
        }
        if (const auto *c = std::get_if<CardPinRequest>(&request)) {
            r.cardAction = c->action;
            received.push_back(r);
            if (cardError)
                return encodeError(out, op, h.id, *cardError);
            return encodeReply(out, op, h.id, EmptyReply{});
        }
        if (const auto *g = std::get_if<CardGenerateRequest>(&request)) {
            r.slot = g->slot;
            received.push_back(r);
            if (cardError)
                return encodeError(out, op, h.id, *cardError);
            for (CardSlot &c : cardSlots) {
                if (c.slot == g->slot)
                    c.alg = 0x14;
            }
            CardGenerateReply made;
            made.point.fill(0x42);
            made.point[0] = 0x04;
            return encodeReply(out, op, h.id, made);
        }
        if (const auto *e = std::get_if<EnrolRequest>(&request)) {
            for (const WantedRecipient &w : e->recipients)
                r.custodies.push_back({ w.type, w.slot, str(w.label) });
            received.push_back(r);
            if (!noVault)
                return error(Errc::Policy);
            custodies = r.custodies;
            noVault = false;
            locked = false;
            return encodeReply(out, op, h.id, EmptyReply{});
        }
        if (const auto *c = std::get_if<CustodySetRequest>(&request)) {
            std::vector<FakeCustody> next;
            for (const CustodyItem &i : c->items) {
                r.custodies.push_back({ i.type, i.type == kCustodyKeep ? i.index : i.slot, str(i.label) });
                if (i.type != kCustodyKeep)
                    next.push_back({ i.type, i.slot, str(i.label) });
                else if (i.index < custodies.size())
                    next.push_back(custodies[i.index]);
                else
                    return error(Errc::Malformed);
            }
            received.push_back(r);
            custodies = next;
            return encodeReply(out, op, h.id, EmptyReply{});
        }
        if (std::holds_alternative<LockRequest>(request)) {
            locked = true;
            return encodeReply(out, op, h.id, EmptyReply{});
        }
        if (const auto *s = std::get_if<SsoRequest>(&request)) {
            sso = s->on;
            return encodeReply(out, op, h.id, EmptyReply{});
        }
        if (const auto *l = std::get_if<ManagerListRequest>(&request)) {
            received.push_back(r);
            if (refuseList)
                return error(Errc::Policy);
            locked = false;
            // Two entries a reply, to exercise the paging.
            ManagerListReply reply{ 7, static_cast<uint32_t>(entries.size()), l->from, {} };
            m_attributes.clear();
            for (; reply.next < entries.size() && reply.items.size() < 2; ++reply.next) {
                const FakeEntry &e = entries[reply.next];
                Attributes &a = m_attributes.emplace_back();
                for (const auto &[n, v] : e.attributes)
                    a.push_back({ n, v });
                reply.items.push_back({ e.owner, e.id, e.collection, e.label, a, e.contentType, 100, 200, e.policy });
            }
            return encodeReply(out, op, h.id, reply);
        }
        if (const auto *g = std::get_if<ManagerGetRequest>(&request)) {
            r.ids = { g->id };
            received.push_back(r);
            const FakeEntry *e = find(g->id);
            if (!e)
                return error(Errc::NotFound);
            return encodeReply(out, op, h.id, GetReply{ view(e->value) });
        }
        if (const auto *p = std::get_if<ManagerPutRequest>(&request)) {
            r.mask = p->mask;
            r.owner = str(p->owner);
            r.collection = str(p->collection);
            r.label = str(p->label);
            r.contentType = str(p->contentType);
            r.value = text(p->value);
            r.ids = { p->id };
            received.push_back(r);
            FakeEntry *e = p->mask == kPutAll && p->id == SecretId{} ? &entries.emplace_back() : find(p->id);
            if (!e)
                return error(Errc::NotFound);
            if (e->id == SecretId{})
                e->id = nextId();
            if (p->mask & kPutOwner)
                e->owner = r.owner;
            if (p->mask & kPutCollection)
                e->collection = r.collection;
            if (p->mask & kPutLabel)
                e->label = r.label;
            if (p->mask & kPutAttributes) {
                e->attributes.clear();
                for (const Attribute &a : p->attributes)
                    e->attributes.emplace_back(str(a.name), str(a.value));
            }
            if (p->mask & kPutValue) {
                e->value = r.value;
                e->contentType = r.contentType;
            }
            return encodeReply(out, op, h.id, StoreReply{ e->id });
        }
        if (const auto *c = std::get_if<ManagerChangeRequest>(&request)) {
            r.action = c->action;
            r.collection = str(c->collection);
            r.ids = c->ids;
            received.push_back(r);
            for (const SecretId &id : c->ids) {
                if (!find(id))
                    return error(Errc::NotFound);
            }
            for (const SecretId &id : c->ids) {
                if (c->action == ManagerAction::Delete)
                    std::erase_if(entries, [&](const FakeEntry &e) { return e.id == id; });
                else if (c->action == ManagerAction::Unmark)
                    find(id)->policy = 0;
                else
                    find(id)->collection = r.collection;
            }
            return encodeReply(out, op, h.id, ManagerChangeReply{ static_cast<uint16_t>(c->ids.size()) });
        }
        return error(Errc::Unsupported);
    }

    std::string m_dir;
    int m_listen = -1;
    std::atomic<int> m_client = -1;
    std::thread m_thread;
    uint8_t m_ids = 0;
    std::vector<Attributes> m_attributes; // the views of the reply being written
};

const QString kPersonal = [] {
    char path[4096];
    const ssize_t n = ::readlink("/proc/self/exe", path, sizeof(path) - 1);
    return QStringLiteral("exe:") + QString::fromUtf8(path, static_cast<qsizetype>(n));
}();

// A window that answers every question yes and never opens a dialog by itself.
struct Window
{
    MainWindow w;
    std::vector<QString> asked;
    std::optional<EntryFields> nextEntry;
    QString nextName;
    bool answer = true;
    std::optional<QList<Choice>> nextCustodies;
    QList<Custody> shownCustodies;
    Machine shownMachine;
    Window()
    {
        w.setConfirm([this](const QString &, const QString &text) {
            asked.push_back(text);
            return answer;
        });
        w.setEditEntry([this](const EntryFields &, bool) { return std::exchange(nextEntry, std::nullopt); });
        w.setAskName([this](const QString &, const QString &, const QString &) { return nextName; });
        w.setEditCustodies([this](const QList<Custody> &current, const Machine &machine) {
            shownCustodies = current;
            shownMachine = machine;
            return std::exchange(nextCustodies, std::nullopt);
        });
        w.resize(980, 620);
        w.show();
    }
    int rowOf(std::string_view label)
    {
        const auto &items = w.model()->items();
        for (int row = 0; row < items.size(); ++row) {
            if (items.at(row).label.toStdString() == label)
                return row;
        }
        return -1;
    }
    void select(std::string_view label)
    {
        const int row = rowOf(label);
        REQUIRE(row >= 0);
        w.selectRow(row);
    }
    void render(const char *name)
    {
        QCoreApplication::processEvents();
        w.grab().save(QStringLiteral(BSECRET_TEST_RENDERS "/manager-%1.png").arg(QString::fromLatin1(name)));
    }
};

void fill(FakeBroker &b)
{
    b.add("exe:/usr/bin/balsa", "mail", "imap bogdan@example.org", "hunter2", "text/plain", vault::kPolicyAlways);
    b.add("exe:/usr/bin/git", "default", "github.com token", "ghp_123");
    b.add(kPersonal.toStdString(), "personal", "bank PIN", "4321");
    b.add(kPersonal.toStdString(), "travel", "travel", "", std::string(kGroupMarker)); // an empty group
    b.add("exe:/usr/bin/ssh-keygen", "default", "key blob", std::string("\x01\x02", 2), "application/octet-stream");
}

} // namespace

TEST_CASE("Lists every program's entries by group and program; the empty group's marker is not an entry")
{
    FakeBroker broker;
    fill(broker);
    Window win;
    REQUIRE(win.w.start());
    REQUIRE(waitFor([&] { return win.w.showsEntries() && win.w.model()->rowCount() == 4; }));
    CHECK(win.w.groups() == QStringList{ "default", "mail", "personal", "travel" });
    CHECK(win.w.programs().contains(QStringLiteral("exe:/usr/bin/git")));
    CHECK(win.w.model()->programName(kPersonal) == QStringLiteral("Personal"));
    const auto &items = win.w.model()->items();
    CHECK(std::ranges::find_if(items, [](const Item &i) { return i.label == "imap bogdan@example.org"; })->always);
    CHECK(broker.got(Op::ManagerList).size() >= 3); // two entries a reply: three replies
    win.select("imap bogdan@example.org");
    win.render("list");
}

TEST_CASE("The value only on request: shown in the masked field, copied to the clipboard marked as a secret")
{
    FakeBroker broker;
    fill(broker);
    Window win;
    REQUIRE(win.w.start());
    REQUIRE(waitFor([&] { return win.w.model()->rowCount() == 4; }));
    win.select("github.com token");
    CHECK(win.w.valueShown().isEmpty());
    CHECK(broker.got(Op::ManagerGet).empty());
    auto buttons = win.w.findChildren<QPushButton *>();
    QPushButton *show = *std::ranges::find_if(buttons, [](QPushButton *b) { return b->text() == "Show"; });
    show->click();
    REQUIRE(waitFor([&] { return win.w.valueShown() == QStringLiteral("ghp_123"); }));
    win.render("shown");
    show->click(); // hide
    CHECK(win.w.valueShown().isEmpty());

    win.w.copyValue();
    REQUIRE(waitFor([&] { return QApplication::clipboard()->text() == QStringLiteral("ghp_123"); }));
    CHECK(QApplication::clipboard()->mimeData()->data(QStringLiteral("x-kde-passwordManagerHint")) == "secret");

    // A binary value is neither shown nor copied as text.
    win.select("key blob");
    CHECK_FALSE(show->isEnabled());
    win.select("bank PIN"); // selecting another entry hides what was shown
    CHECK(win.w.valueShown().isEmpty());
}

TEST_CASE("New, edit (owner, label, value), move, un-mark and delete send the manager operations")
{
    FakeBroker broker;
    fill(broker);
    Window win;
    REQUIRE(win.w.start());
    REQUIRE(waitFor([&] { return win.w.model()->rowCount() == 4; }));

    win.nextEntry = EntryFields{ QStringLiteral("exe:/usr/bin/git"),
                                 QStringLiteral("work"),
                                 QStringLiteral("gitlab"),
                                 { { QStringLiteral("host"), QStringLiteral("gitlab.example") } },
                                 QByteArray("glpat-9") };
    win.w.newEntry();
    REQUIRE(waitFor([&] { return win.rowOf("gitlab") >= 0; }));
    auto puts = broker.got(Op::ManagerPut);
    REQUIRE(puts.size() == 1);
    CHECK(puts[0].mask == kPutAll);
    CHECK(puts[0].owner == "exe:/usr/bin/git");
    CHECK(puts[0].collection == "work");
    CHECK(puts[0].value == "glpat-9");
    CHECK(puts[0].contentType == "text/plain");

    // Edit: the editor is handed the current value; only what changed is sent (owner and label, not the value).
    win.select("github.com token");
    win.nextEntry =
            EntryFields{ kPersonal, QStringLiteral("default"), QStringLiteral("github (mine)"), {}, std::nullopt };
    win.w.editEntry();
    REQUIRE(waitFor([&] { return win.rowOf("github (mine)") >= 0; }));
    puts = broker.got(Op::ManagerPut);
    REQUIRE(puts.size() == 2);
    CHECK(puts[1].mask == (kPutOwner | kPutLabel));
    CHECK(puts[1].owner == kPersonal.toStdString());
    CHECK(broker.got(Op::ManagerGet).size() == 1); // fetched for the editor

    win.select("imap bogdan@example.org");
    win.w.moveSelected(QStringLiteral("default")); // a program's entry: asked first
    REQUIRE(waitFor([&] { return !broker.got(Op::ManagerChange).empty(); }));
    CHECK(win.asked.back().contains(QStringLiteral("may not find")));
    auto changes = broker.got(Op::ManagerChange);
    CHECK(changes[0].action == ManagerAction::SetCollection);
    CHECK(changes[0].collection == "default");

    REQUIRE(waitFor([&] { return win.rowOf("imap bogdan@example.org") >= 0; }));
    win.select("imap bogdan@example.org");
    win.w.unmarkSelected();
    REQUIRE(waitFor([&] { return broker.got(Op::ManagerChange).size() == 2; }));
    CHECK(broker.got(Op::ManagerChange)[1].action == ManagerAction::Unmark);

    win.answer = false; // "no": nothing is deleted
    REQUIRE(waitFor([&] { return win.rowOf("bank PIN") >= 0; }));
    win.select("bank PIN");
    win.w.deleteSelected();
    CHECK(broker.got(Op::ManagerChange).size() == 2);
    win.answer = true;
    win.w.deleteSelected();
    REQUIRE(waitFor([&] { return win.rowOf("bank PIN") < 0 && broker.got(Op::ManagerChange).size() == 3; }));
    CHECK(broker.got(Op::ManagerChange)[2].action == ManagerAction::Delete);
    CHECK(win.asked.back() == QStringLiteral("Delete “bank PIN”?"));
}

TEST_CASE("Groups: a new empty group is a marker entry; rename and delete act on every member and the marker")
{
    FakeBroker broker;
    fill(broker);
    Window win;
    REQUIRE(win.w.start());
    REQUIRE(waitFor([&] { return win.w.model()->rowCount() == 4; }));

    win.nextName = QStringLiteral("shopping");
    win.w.newGroup();
    REQUIRE(waitFor([&] { return win.w.groups().contains(QStringLiteral("shopping")); }));
    const auto put = broker.got(Op::ManagerPut).at(0);
    CHECK(put.contentType == kGroupMarker);
    CHECK(put.owner == kPersonal.toStdString());
    CHECK(put.value.empty());
    CHECK(win.w.model()->rowCount() == 4); // still no entry

    win.nextName = QStringLiteral("holidays");
    win.w.renameGroup(QStringLiteral("travel"));
    REQUIRE(waitFor([&] { return win.w.groups().contains(QStringLiteral("holidays")); }));
    CHECK_FALSE(win.w.groups().contains(QStringLiteral("travel")));

    win.w.deleteGroup(QStringLiteral("default")); // two entries
    REQUIRE(waitFor([&] { return !win.w.groups().contains(QStringLiteral("default")); }));
    CHECK(win.asked.back().contains(QStringLiteral("2 entries")));
    const auto changes = broker.got(Op::ManagerChange);
    CHECK(changes.back().action == ManagerAction::Delete);
    CHECK(changes.back().ids.size() == 2);
    win.render("groups");
}

TEST_CASE("The pages: no B.Secret, no vault, refused, and locked from elsewhere (the view empties itself)")
{
    {
        Window win; // no broker: nothing listens
        setenv("XDG_RUNTIME_DIR", "/nonexistent-bsecret-test", 1);
        CHECK_FALSE(win.w.start());
        CHECK(win.w.pageText().contains(QStringLiteral("not running")));
        win.render("not-running");
    }
    {
        FakeBroker broker;
        broker.noVault = true;
        Window win;
        REQUIRE(win.w.start());
        REQUIRE(waitFor([&] { return win.w.showsSetup(); }));
        CHECK(broker.got(Op::ManagerList).empty());
    }
    {
        FakeBroker broker;
        broker.refuseList = true;
        broker.locked = true; // as live: refused while locked
        Window win;
        REQUIRE(win.w.start());
        REQUIRE(waitFor([&] { return win.w.pageText().contains(QStringLiteral("not let in")); }));
        // The 2 s Status poll does not replace the refusal with "locked" (it did, live on the blade).
        waitFor([] { return false; }, 2600);
        CHECK(win.w.pageText().contains(QStringLiteral("not let in")));
        win.render("refused");
    }
    {
        FakeBroker broker;
        fill(broker);
        Window win;
        REQUIRE(win.w.start());
        REQUIRE(waitFor([&] { return win.w.model()->rowCount() == 4; }));
        {
            std::lock_guard lock(broker.mutex);
            broker.locked = true; // another program locked the vault
        }
        REQUIRE(waitFor([&] { return !win.w.showsEntries(); }, 5000)); // the 2 s Status poll
        CHECK(win.w.model()->rowCount() == 0);
        CHECK(win.w.pageText().contains(QStringLiteral("locked")));
        win.render("locked");
    }
}

TEST_CASE("The entry dialog: new needs a label, a group and a value; an edit leaves the value unless typed")
{
    EntryFields initial{
        QStringLiteral("exe:/usr/bin/balsa"), QStringLiteral("mail"), QStringLiteral("imap"), {}, QByteArray("hunter2")
    };
    EntryDialog edit(kPersonal, { QStringLiteral("exe:/usr/bin/balsa") }, { QStringLiteral("mail") }, initial, true);
    EntryFields f = edit.fields();
    CHECK(f.owner == QStringLiteral("exe:/usr/bin/balsa"));
    CHECK_FALSE(f.value); // untouched
    auto *label = edit.findChildren<QLineEdit *>().at(0);
    label->setText(QStringLiteral("imap (work)"));
    CHECK(edit.fields().label == QStringLiteral("imap (work)"));
    // A program's entry moved to another group: the warning shows.
    auto *group = edit.findChildren<QComboBox *>().at(0);
    const auto labels = edit.findChildren<QLabel *>();
    QLabel *warning =
            *std::ranges::find_if(labels, [](QLabel *l) { return l->text().contains(QStringLiteral("may not find")); });
    CHECK(warning->isHidden());
    group->setCurrentText(QStringLiteral("other"));
    CHECK_FALSE(warning->isHidden());
    edit.show();
    QCoreApplication::processEvents();
    edit.grab().save(QStringLiteral(BSECRET_TEST_RENDERS "/manager-dialog-edit.png"));

    EntryDialog create(kPersonal, {}, { QStringLiteral("default") },
                       EntryFields{ kPersonal, QStringLiteral("default"), {}, {}, {} }, false);
    auto *ok = create.findChild<QDialogButtonBox *>()->button(QDialogButtonBox::Ok);
    CHECK_FALSE(ok->isEnabled());
    create.findChildren<QLineEdit *>().at(0)->setText(QStringLiteral("bank"));
    CHECK_FALSE(ok->isEnabled()); // no value yet
    const auto edits = create.findChildren<QLineEdit *>();
    auto *value = *std::ranges::find_if(edits, [](QLineEdit *e) { return e->echoMode() == QLineEdit::Password; });
    value->setText(QStringLiteral("s3cret"));
    Q_EMIT value->textEdited(value->text());
    CHECK(ok->isEnabled());
    CHECK(create.fields().value == QByteArray("s3cret"));
    CHECK(create.fields().owner == kPersonal);
    create.show();
    QCoreApplication::processEvents();
    create.grab().save(QStringLiteral(BSECRET_TEST_RENDERS "/manager-dialog-new.png"));

    const QString pw = EntryDialog::generatePassword();
    CHECK(pw.size() == 20);
    CHECK(pw != EntryDialog::generatePassword());
}

TEST_CASE("No vault: the setup page offers the card's P-384 slots, the TPM, a passphrase, a recovery key; Enrol")
{
    FakeBroker broker;
    broker.noVault = true;
    broker.tpm = true;
    broker.cardSlots = { { 0x9A, 0x14, kUsedBySsh }, { 0x82, 0x14 }, { 0x83, 0x11 }, { 0x84, 0x14 }, { 0x85, 0 } };
    Window win;
    REQUIRE(win.w.start());
    REQUIRE(waitFor([&] { return win.w.showsSetup() && win.w.setupPage()->cardBoxes().size() == 3; }));
    SetupPage *page = win.w.setupPage();
    const auto boxes = page->cardBoxes();
    CHECK(boxes[0]->isChecked()); // E6: the first P-384 key and the recovery key
    CHECK(boxes[0]->isEnabled());
    CHECK_FALSE(boxes[1]->isEnabled()); // a P-256 key
    CHECK(boxes[1]->text().contains(QStringLiteral("P-256")));
    CHECK_FALSE(boxes[2]->isChecked());
    CHECK(page->recoveryBox()->isChecked());
    CHECK(page->tpmBox()->isEnabled());
    CHECK_FALSE(page->tpmBox()->isChecked());
    CHECK_FALSE(page->passphraseBox()->isChecked());
    CHECK(broker.got(Op::CardInfo).size() == 1);
    // The label for slot 82, and a passphrase too.
    // Waited for: a widget added to a shown layout is shown by a queued event (the blade's run looked before it).
    QLineEdit *label = nullptr;
    REQUIRE(waitFor([&] {
        for (QLineEdit *e : page->findChildren<QLineEdit *>()) {
            if (e->isEnabled() && e->isVisible())
                label = e;
        }
        return label != nullptr;
    }));
    label->setText(QStringLiteral("work"));
    page->passphraseBox()->setChecked(true);
    win.render("setup");
    // Nothing chosen: no vault to create.
    for (QCheckBox *b : { boxes[0], page->passphraseBox(), page->recoveryBox() })
        b->setChecked(false);
    CHECK_FALSE(page->createButton()->isEnabled());
    for (QCheckBox *b : { boxes[0], page->passphraseBox(), page->recoveryBox() })
        b->setChecked(true);
    // The 2 s Status poll leaves the page (and the choices) alone.
    waitFor([] { return false; }, 2300);
    CHECK(label->text() == QStringLiteral("work"));

    page->createButton()->click();
    REQUIRE(waitFor([&] { return broker.got(Op::Enrol).size() == 1; }));
    CHECK(broker.got(Op::Enrol)[0].custodies
          == std::vector<FakeCustody>{
                  { kCustodyPiv, 0x82, "work" }, { kCustodyPassphrase, 0, {} }, { kCustodyRecovery, 0, {} } });
    // Created: the window opens it.
    REQUIRE(waitFor([&] { return win.w.showsEntries(); }));
    CHECK(win.w.custodies().size() == 3);

    // No card, no TPM: said so; the rest stays.
    FakeBroker none;
    none.noVault = true;
    none.cardPresent = false;
    Window bare;
    REQUIRE(bare.w.start());
    REQUIRE(waitFor([&] { return bare.w.showsSetup() && !none.got(Op::CardInfo).empty(); }));
    waitFor([] { return false; }, 200);
    CHECK(bare.w.setupPage()->cardBoxes().isEmpty());
    CHECK_FALSE(bare.w.setupPage()->tpmBox()->isEnabled());
    const auto labels = bare.w.setupPage()->findChildren<QLabel *>();
    CHECK(std::ranges::any_of(labels, [](QLabel *l) { return l->text().contains(QStringLiteral("No smart card")); }));
    CHECK(bare.w.setupPage()->createButton()->isEnabled()); // the recovery key alone
    bare.render("setup-nocard");
}

TEST_CASE("Custodies: the dialog is handed the vault's list and the machine; its choice goes out as one CustodySet")
{
    FakeBroker broker;
    fill(broker);
    broker.cardSlots = { { 0x83, 0x14 }, { 0x84, 0x14 } };
    Window win;
    REQUIRE(win.w.start());
    REQUIRE(waitFor([&] { return win.w.model()->rowCount() == 4; }));
    // Refresh (F5) lists again what programs stored meanwhile (it did not, live in stage 2).
    broker.add("exe:/usr/bin/secret-tool", "default", "stored later", "v");
    const auto actions = win.w.findChildren<QAction *>();
    (*std::ranges::find_if(actions, [](QAction *a) { return a->text() == QStringLiteral("Refresh"); }))->trigger();
    REQUIRE(waitFor([&] { return win.w.model()->rowCount() == 5; }));

    // Kept recovery first, a passphrase added, the card removed.
    win.nextCustodies = QList<Choice>{ { 1, { kCustodyRecovery, 0, {} } }, { -1, { kCustodyPassphrase, 0, {} } } };
    win.w.editCustodies();
    REQUIRE(waitFor([&] { return broker.got(Op::CustodySet).size() == 1; }));
    CHECK(win.shownCustodies.size() == 2);
    CHECK(win.shownCustodies[0].label == QStringLiteral("work card"));
    CHECK(win.shownMachine.cardRead);
    CHECK(win.shownMachine.p384Slots() == QList<uint8_t>{ 0x83, 0x84 });
    CHECK(broker.got(Op::CustodySet)[0].custodies
          == std::vector<FakeCustody>{ { kCustodyKeep, 1, {} }, { kCustodyPassphrase, 0, {} } });
    REQUIRE(waitFor([&] { return win.w.custodies().size() == 2 && win.w.custodies()[1].type == kCustodyPassphrase; }));

    // Cancelled: nothing sent.
    win.w.editCustodies();
    waitFor([] { return false; }, 300);
    CHECK(broker.got(Op::CustodySet).size() == 1);
}

TEST_CASE("The custodies dialog: add, remove, change, move; what a change costs; the last custody stays")
{
    const QList<Custody> current{ { kCustodyPiv, 0x83, QStringLiteral("work") },
                                  { kCustodyPassphrase, 0, {} },
                                  { kCustodyRecovery, 0, {} } };
    Machine machine;
    machine.cardRead = machine.card = true;
    machine.cardSlots = { { 0x83, 0x14 }, { 0x84, 0x14 } };
    CustodyDialog d(current, machine);
    CHECK_FALSE(d.changed());
    CHECK(d.note().contains(QStringLiteral("No change")));

    // An addition and a new order: no new master.
    d.addCard(0x84, QStringLiteral("spare"));
    for (int row = 3; row > 0; --row)
        d.move(row, -1); // to the top
    CHECK(d.changed());
    CHECK_FALSE(d.rotates());
    CHECK(d.choices()[0].keep == -1);
    CHECK(d.choices()[0].custody.slot == 0x84);
    CHECK(d.choices()[1].keep == 0);
    CHECK_FALSE(d.note().contains(QStringLiteral("new master")));
    CHECK(d.note().contains(QStringLiteral("master key stays")));
    CHECK_FALSE(d.note().contains(QStringLiteral("recovery key"))); // only a card added: nothing more to ask
    d.addNew(kCustodyPassphrase); // one passphrase only
    CHECK(d.choices().size() == 4);

    // Changing the passphrase: a removal, so a new master; the note says what will be asked.
    d.changeAt(2);
    CHECK(d.choices()[2].keep == -1);
    CHECK(d.rotates());
    CHECK(d.note().contains(QStringLiteral("new master")));
    CHECK(d.note().contains(QStringLiteral("passphrase")));
    CHECK(d.note().contains(QStringLiteral("recovery key, typed again, or a new one")));
    d.changeAt(0); // a card has nothing to change
    CHECK(d.choices()[0].keep == -1);
    CHECK(d.choices()[0].custody.type == kCustodyPiv);
    d.show();
    QCoreApplication::processEvents();
    d.grab().save(QStringLiteral(BSECRET_TEST_RENDERS "/manager-custodies.png"));

    // Removing down to one: the last stays.
    CustodyDialog one({ { kCustodyRecovery, 0, {} }, { kCustodyPassphrase, 0, {} } }, Machine{});
    one.removeAt(1);
    CHECK(one.rotates());
    CHECK(one.note().contains(QStringLiteral("Removed or changed: passphrase")));
    one.removeAt(0);
    CHECK(one.choices().size() == 1);
    CHECK(one.choices()[0].custody.type == kCustodyRecovery);
}

TEST_CASE("The card dialog: tries, the management key's warning, every slot and who uses it; its operations")
{
    FakeBroker broker;
    fill(broker);
    broker.cardSlots = { { 0x9A, 0x14, kUsedBySsh },   { 0x9C, 0x14 }, { 0x9D, 0x11 }, { 0x9E, 0 }, { 0x82, 0x11 },
                         { 0x83, 0x14, kUsedByVault }, { 0x84, 0 } };
    Window win;
    REQUIRE(win.w.start());
    REQUIRE(waitFor([&] { return win.w.model()->rowCount() == 4; }));
    win.w.showCard();
    CardDialog *card = win.w.cardDialog();
    REQUIRE(card);
    REQUIRE(waitFor([&] { return card->machine().cardRead && !card->busy(); }));
    const QString summary = card->summary();
    CHECK(summary.contains(QStringLiteral("a PIV card is in the reader")));
    CHECK(summary.contains(QStringLiteral("5 tries left")));
    CHECK(summary.contains(QStringLiteral("3 tries left")));
    CHECK(summary.contains(QStringLiteral("3DES")));
    CHECK(summary.contains(QStringLiteral("does not say whether its management key is still the factory default")));
    QTreeWidget *table = card->table();
    REQUIRE(table->topLevelItemCount() == 7);
    const auto row = [&](int i) {
        QStringList cells;
        for (int c = 0; c < 4; ++c)
            cells.append(table->topLevelItem(i)->text(c));
        return cells.join(QLatin1Char('|'));
    };
    CHECK(row(0) == QStringLiteral("9A|PIV authentication|P-384|the SSH agent"));
    CHECK(row(3) == QStringLiteral("9E|Card authentication|empty|"));
    CHECK(row(5) == QStringLiteral("83|Retired|P-384|your vault (“work card”)"));
    CHECK(row(6) == QStringLiteral("84|Retired|empty|"));
    // Generation only in an empty retired slot: not 9E (empty but not retired), not 83 (the vault's).
    for (const int slot : { 0x9A, 0x9E, 0x82, 0x83 }) {
        card->selectSlot(static_cast<uint8_t>(slot));
        CHECK_FALSE(card->generateButton()->isEnabled());
    }
    card->selectSlot(0x84);
    CHECK(card->generateButton()->isEnabled());
    card->show();
    QCoreApplication::processEvents();
    card->grab().save(QStringLiteral(BSECRET_TEST_RENDERS "/manager-card.png"));

    // Change PIN: CardPin goes out (B.QS asks for the values); the card is read again, the result said.
    const auto buttons = card->findChildren<QPushButton *>();
    const auto button = [&](const QString &text) {
        return *std::ranges::find_if(buttons, [&](QPushButton *b) { return b->text() == text; });
    };
    button(QStringLiteral("Change PIN…"))->click();
    REQUIRE(waitFor([&] { return broker.got(Op::CardPin).size() == 1 && !card->busy(); }));
    CHECK(broker.got(Op::CardPin)[0].cardAction == CardAction::ChangePin);
    CHECK(card->message() == QStringLiteral("The PIN is changed."));
    button(QStringLiteral("Change PUK…"))->click();
    REQUIRE(waitFor([&] { return broker.got(Op::CardPin).size() == 2 && !card->busy(); }));
    CHECK(broker.got(Op::CardPin)[1].cardAction == CardAction::ChangePuk);
    // A wrong PIN typed in B.QS: the tries left.
    {
        std::lock_guard lock(broker.mutex);
        broker.cardError = Error{ Errc::PinRefused, 4 };
        broker.pinTries = 4;
    }
    button(QStringLiteral("Unblock PIN…"))->click();
    REQUIRE(waitFor([&] { return broker.got(Op::CardPin).size() == 3 && !card->busy(); }));
    CHECK(broker.got(Op::CardPin)[2].cardAction == CardAction::UnblockPin);
    CHECK(card->message().contains(QStringLiteral("4 tries left")));
    CHECK(card->summary().contains(QStringLiteral("4 tries left")));

    // Generate in 84: CardGenerate{84}; read again, 84 holds a P-384 key and generation is off for it.
    {
        std::lock_guard lock(broker.mutex);
        broker.cardError.reset();
    }
    card->selectSlot(0x84);
    card->generateButton()->click();
    REQUIRE(waitFor([&] { return broker.got(Op::CardGenerate).size() == 1 && !card->busy(); }));
    CHECK(broker.got(Op::CardGenerate)[0].slot == 0x84);
    CHECK(card->message().contains(QStringLiteral("A P-384 key is now in card slot 84")));
    CHECK(row(6) == QStringLiteral("84|Retired|P-384|"));
    card->selectSlot(0x84);
    CHECK_FALSE(card->generateButton()->isEnabled());
    // The window shows one card dialog at a time.
    win.w.showCard();
    CHECK(win.w.cardDialog() == card);

    // A YubiKey-like card that says its key is the factory default, and one without a reader.
    {
        std::lock_guard lock(broker.mutex);
        broker.keyDefault = KeyDefault::Yes;
    }
    card->read();
    REQUIRE(waitFor([&] { return !card->busy(); }));
    CHECK(card->summary().contains(QStringLiteral("still the factory default: anyone who holds the card")));
    {
        std::lock_guard lock(broker.mutex);
        broker.cardReader = broker.cardPresent = false;
    }
    card->read();
    REQUIRE(waitFor([&] { return !card->busy(); }));
    CHECK(card->summary().contains(QStringLiteral("no card reader")));
    CHECK(table->topLevelItemCount() == 0);
}

TEST_CASE("No vault and no P-384 key yet: the setup page generates one in the first empty retired slot")
{
    FakeBroker broker;
    broker.noVault = true;
    broker.cardSlots = { { 0x9A, 0x14, kUsedBySsh }, { 0x9E, 0 }, { 0x82, 0x11 }, { 0x84, 0 }, { 0x85, 0 } };
    Window win;
    REQUIRE(win.w.start());
    REQUIRE(waitFor([&] { return win.w.showsSetup() && !broker.got(Op::CardInfo).empty(); }));
    waitFor([] { return false; }, 200);
    SetupPage *page = win.w.setupPage();
    REQUIRE(page->cardBoxes().size() == 1); // 82, P-256: listed, not usable; 9A is not a retired slot
    CHECK_FALSE(page->cardBoxes()[0]->isEnabled());
    CHECK(waitFor([&] { return page->generateButton()->isVisible(); }));
    CHECK(page->generateButton()->text().contains(QStringLiteral("slot 84")));
    win.render("setup-generate");
    page->generateButton()->click();
    REQUIRE(waitFor([&] { return broker.got(Op::CardGenerate).size() == 1; }));
    CHECK(broker.got(Op::CardGenerate)[0].slot == 0x84);
    // Read again: 84 is offered (and chosen, the first P-384 key); the next free slot is 85.
    REQUIRE(waitFor([&] { return page->cardBoxes().size() == 2; }));
    CHECK(page->cardBoxes()[1]->isChecked());
    CHECK(page->cardBoxes()[1]->text().contains(QStringLiteral("84")));
    CHECK(page->generateButton()->text().contains(QStringLiteral("slot 85")));
}

TEST_CASE("The custodies dialog's new key: generated through the hook, then added; a failure adds nothing")
{
    const QList<Custody> current{ { kCustodyPiv, 0x83, QStringLiteral("work") }, { kCustodyRecovery, 0, {} } };
    Machine machine;
    machine.cardRead = machine.card = machine.reader = true;
    machine.cardSlots = { { 0x9A, 0x14, kUsedBySsh }, { 0x83, 0x14, kUsedByVault }, { 0x84, 0 }, { 0x85, 0 } };
    std::vector<uint8_t> asked;
    QString answer; // what the hook reports: empty = made
    CustodyDialog d(current, machine, [&](uint8_t slot, std::function<void(const QString &)> done) {
        asked.push_back(slot);
        done(answer);
    });
    CHECK(d.freeSlot() == 0x84);
    answer = QStringLiteral("the management key was wrong.");
    d.generateCard(0x84, QStringLiteral("spare"));
    CHECK(asked == std::vector<uint8_t>{ 0x84 });
    CHECK(d.choices().size() == 2);
    CHECK(d.note().contains(QStringLiteral("No key was generated: the management key was wrong.")));
    answer.clear();
    d.generateCard(0x84, QStringLiteral("spare"));
    REQUIRE(d.choices().size() == 3);
    CHECK(d.choices()[2].keep == -1);
    CHECK(d.choices()[2].custody.slot == 0x84);
    CHECK(d.choices()[2].custody.label == QStringLiteral("spare"));
    CHECK_FALSE(d.rotates()); // an addition: the master stays
    CHECK(d.freeSlot() == 0x85); // 84 is in the list now
    // Without a hook (and in the window's tests' dialogs) there is no new-key entry and nothing is generated.
    CustodyDialog plain(current, machine);
    plain.generateCard(0x84, QStringLiteral("x"));
    CHECK(plain.choices().size() == 2);
}

int main(int argc, char **argv)
{
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    doctest::Context context(argc, argv);
    return context.run();
}
