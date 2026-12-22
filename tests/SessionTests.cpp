// SPDX-License-Identifier: GPL-3.0-or-later
// BSecret::Session, the desktop's side of the prompt channel (docs/session.md): each prompt as a model — texts,
// fields, buttons, focus, checks — from the core's message to the answer the core reads; the channel; the supervisor
// with scripts as the core, and with the real bsecret-core and bsecret client. BSECRET_TEST_CORE and BSECRET_TEST_CLI
// override the programs' paths (runs outside the build tree).
#define DOCTEST_CONFIG_IMPLEMENT
#include "proto/Prompt.hpp"
#include "session/Channel.hpp"
#include "session/Mark.hpp"

#include <doctest/doctest.h>

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QProcess>
#include <QRegularExpression>
#include <QTemporaryDir>

#include <csignal>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace bsecret;
using namespace bsecret::proto;
using session::Channel;
using session::Refusal;
using Model = session::Prompt;
using Role = Model::Role;

namespace doctest {
template <>
struct StringMaker<QString>
{
    static String convert(const QString &s) { return s.toUtf8().constData(); }
};
template <>
struct StringMaker<QStringList>
{
    static String convert(const QStringList &s) { return s.join(QStringLiteral(" | ")).toUtf8().constData(); }
};
} // namespace doctest

namespace {

bool waitFor(const std::function<bool()> &done, int ms = 5000)
{
    QElapsedTimer t;
    t.start();
    while (!done()) {
        if (t.elapsed() >= ms)
            return false;
        QCoreApplication::processEvents(QEventLoop::AllEvents | QEventLoop::WaitForMoreEvents, 20);
    }
    return true;
}

void pause(int ms)
{
    (void)waitFor([] { return false; }, ms);
}

// The core's end of a channel, speaking the codec, and what the channel told its desktop.
struct Desk
{
    int core = -1;
    std::vector<uint8_t> buffer = std::vector<uint8_t>(kMaxMessage);
    std::vector<uint8_t> received;
    std::unique_ptr<Channel> channel;
    QList<Model> prompts;
    int withdrawn = 0;
    QList<bool> locks;
    uint32_t id = 0;

    Desk()
    {
        int pair[2];
        REQUIRE(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) == 0);
        core = pair[1];
        channel = std::make_unique<Channel>(pair[0]);
        QObject::connect(channel.get(), &Channel::prompted, channel.get(),
                         [this](const Model &prompt) { prompts.append(prompt); });
        QObject::connect(channel.get(), &Channel::withdrawn, channel.get(), [this] { ++withdrawn; });
        QObject::connect(channel.get(), &Channel::lockedChanged, channel.get(),
                         [this](bool locked) { locks.append(locked); });
    }
    ~Desk() { hangUp(); }
    void hangUp()
    {
        if (core >= 0)
            ::close(std::exchange(core, -1));
    }
    void raw(ByteView message)
    {
        REQUIRE(::send(core, message.data(), message.size(), MSG_NOSIGNAL) == ssize_t(message.size()));
    }
    void send(uint32_t withId, const Prompt &prompt)
    {
        const auto message = encodePrompt(buffer, withId, prompt);
        REQUIRE(message);
        raw(*message);
    }
    Model show(const Prompt &prompt)
    {
        const qsizetype before = prompts.size();
        send(++id, prompt);
        REQUIRE(waitFor([&] { return prompts.size() > before; }));
        CHECK(prompts.last().id == id);
        CHECK(prompts.last().type == typeOf(prompt));
        return prompts.last();
    }
    // The packet the core reads; empty: none was sent.
    ByteView packet()
    {
        received.assign(kMaxMessage, 0);
        const ssize_t n = recv(core, received.data(), received.size(), MSG_DONTWAIT);
        received.resize(n > 0 ? size_t(n) : 0);
        return received;
    }
    // What the core reads: "nothing", "no", "once", "until lock", "always", with the secret typed after it.
    QString answer()
    {
        if (packet().empty())
            return QStringLiteral("nothing");
        const auto a = decodeAnswer(received);
        REQUIRE(a);
        CHECK(a->header.id == id);
        CHECK_FALSE(a->status);
        const auto name = [](Consent c) {
            return QStringList{ QStringLiteral("no"), QStringLiteral("once"), QStringLiteral("until lock"),
                                QStringLiteral("always") }
                    .at(int(c));
        };
        const auto secret = [](ByteView v) { return QStringLiteral(" '") + QString::fromStdString(text(v)) + u'\''; };
        if (const auto *u = std::get_if<UnlockAnswer>(&a->answer))
            return u->cancelled ? QStringLiteral("no") : QStringLiteral("once") + secret(u->pin);
        if (const auto *s = std::get_if<SshAnswer>(&a->answer))
            return name(s->consent) + (s->pin.empty() ? QString() : secret(s->pin));
        return name(std::get<Consent>(a->answer));
    }
    // Answers with what a button (-1: Enter in the last field, -2: Escape) does; else what the refusal says.
    QString act(int button, const QStringList &typed = {})
    {
        REQUIRE_FALSE(prompts.isEmpty());
        const Model &prompt = prompts.last();
        const auto result = button == -2 ? prompt.cancel()
                : button == -1           ? prompt.submit(typed)
                                         : prompt.press(button, typed);
        if (result) {
            channel->answer(*result);
            return answer();
        }
        CHECK(answer() == QStringLiteral("nothing"));
        const Refusal &r = result.error();
        return QStringLiteral("%1/%2/%3").arg(r.error).arg(r.clearFrom).arg(r.focus);
    }
};

constexpr int kEnter = -1;
constexpr int kEscape = -2;
const QString kNothingHappens = QStringLiteral("/2/-1");

QStringList buttons(const Model &m)
{
    QStringList texts;
    for (const Model::Button &b : m.buttons)
        texts.append(b.text);
    return texts;
}

// What every prompt keeps to: it starts on a field or on the "no", never on a yes; Enter alone never says yes; Escape
// is a no; buttons say what they are.
void keepsTheRules(Desk &desk, const Prompt &prompt, bool emptyIsAnAnswer = false)
{
    const Model m = desk.show(prompt);
    CHECK(m.fields.size() <= 2);
    CHECK(m.focus == 0);
    CHECK_FALSE(m.title.isEmpty());
    const bool one = m.buttons.size() == 1; // a message to close
    if (!one) {
        CHECK(m.buttons.first().role == Role::No);
        CHECK(m.buttons.first().consent == 0);
        CHECK(std::ranges::count(m.buttons, Role::Yes, &Model::Button::role) == 1);
        CHECK(m.buttons.at(m.enter).role == Role::Yes);
    }
    for (qsizetype i = one ? 0 : 1; i < m.buttons.size(); ++i)
        CHECK(m.buttons.at(i).consent != 0);
    CHECK(desk.act(kEscape) == QStringLiteral("no"));
    if (m.fields.isEmpty() && !one) {
        desk.show(prompt);
        CHECK(desk.act(0) == QStringLiteral("no")); // Enter on the button that has the focus
    } else if (!m.fields.isEmpty() && !emptyIsAnAnswer) {
        desk.show(prompt);
        CHECK(desk.act(kEnter, QStringList(m.fields.size())) == kNothingHappens);
        CHECK(desk.act(0, { QStringLiteral("typed") }) == QStringLiteral("no")); // a no carries nothing
    }
}

AskPrompt ask(AskKind kind)
{
    return { "/usr/bin/bsecret-askpass",
             "/usr/bin/ssh-add",
             "ssh-add",
             "/usr/bin/bash",
             "bash",
             "",
             kind,
             "",
             "Enter passphrase:",
             "",
             "",
             "" };
}

SshSignPrompt ssh(bool askPin, bool untilLock)
{
    return {
        "/usr/bin/ssh", "/usr/bin/bash", "bash", "bogdan", "blade", "SHA256:abc", "PIV AUTH", askPin, 4, untilLock
    };
}

} // namespace

TEST_CASE("Every prompt: starts on a field or a no, Enter alone never says yes, Escape is a no")
{
    Desk desk;
    using enum CustodyChange;
    for (uint16_t custody = 2; custody <= 5; ++custody)
        keepsTheRules(desk, UnlockPrompt{ custody, "main", 3 });
    keepsTheRules(desk, NewSecretPrompt{ 3 });
    keepsTheRules(desk, NewSecretPrompt{ 4 });
    keepsTheRules(desk, ConsentPrompt{ "/x", "y", 4, true });
    keepsTheRules(desk, ConfirmSsoPrompt{ "/x" });
    keepsTheRules(desk, ManagerAccessPrompt{ "/x" });
    keepsTheRules(desk, ConfirmCustodyPrompt{ "/x", true, { { Kept, 2, "a" }, { Removed, 5, "" } } });
    keepsTheRules(desk, ConfirmEnrolPrompt{ "/x", { { 2, "a" } } });
    keepsTheRules(desk, ShowSecretPrompt{ 5, "AAAA" });
    keepsTheRules(desk, RecoveryChoicePrompt{ true });
    for (uint8_t action = 1; action <= 4; ++action)
        for (uint8_t what = 1; what <= kLastCardSecret; ++what)
            keepsTheRules(desk, CardSecretPrompt{ "/x", CardAction(action), CardSecret(what), 3, 0x84, 0x03 });
    for (uint8_t kind = 1; kind <= kLastAskKind; ++kind)
        keepsTheRules(desk, ask(AskKind(kind)), true);
    keepsTheRules(desk, ssh(false, true));
    keepsTheRules(desk, ssh(true, true));
    // Another program's question is the only one without the mark, and the only quotation.
    for (const Model &m : std::as_const(desk.prompts)) {
        CHECK(m.marked == (m.type != kAskPrompt));
        CHECK(m.quoted == (m.type == kAskPrompt));
    }
}

TEST_CASE("Unlock: the card by its label with its tries, the other custodies, the secret as typed")
{
    Desk desk;
    Model m = desk.show(UnlockPrompt{ 2, "main", 3 });
    CHECK(m.title == QStringLiteral("Unlock your secrets"));
    CHECK(m.text == QStringLiteral("Insert the smart card “main” and type its PIN. 3 tries left."));
    REQUIRE(m.fields.size() == 1);
    CHECK(m.fields[0].placeholder == QStringLiteral("PIN"));
    CHECK(m.fields[0].hidden);
    CHECK(m.fields[0].maxLength == 64);
    CHECK(buttons(m) == QStringList{ QStringLiteral("Cancel"), QStringLiteral("Unlock") });
    CHECK(desk.act(1, { QString() }) == kNothingHappens);
    CHECK(desk.act(kEnter, { QStringLiteral("123456") }) == QStringLiteral("once '123456'"));
    CHECK(desk.show(UnlockPrompt{ 2, "", 1 }).text
          == QStringLiteral("Insert your smart card and type its PIN. One try is left before the card locks."));
    CHECK(desk.show(UnlockPrompt{ 2, "", -1 }).text == QStringLiteral("Insert your smart card and type its PIN."));
    CHECK(desk.show(UnlockPrompt{ 3, "", -1 }).text
          == QStringLiteral("Type the PIN of your secrets on this computer's TPM."));
    CHECK(desk.show(UnlockPrompt{ 4, "", -1 }).text == QStringLiteral("Type your B.Secret passphrase."));
    CHECK(desk.show(UnlockPrompt{ 5, "", -1 }).text == QStringLiteral("Type your recovery key."));
    CHECK(desk.show(UnlockPrompt{ 9, "", -1 }).text == QStringLiteral("Type the secret that opens your vault."));
    CHECK(desk.act(1, { QString(65, u'x') }) == QStringLiteral("no")); // more than the protocol takes
}

TEST_CASE("NewSecret: typed twice, within the custody's limit in bytes")
{
    Desk desk;
    Model m = desk.show(NewSecretPrompt{ 4 });
    CHECK(m.title == QStringLiteral("Choose a passphrase"));
    REQUIRE(m.fields.size() == 2);
    CHECK(m.fields[0].placeholder == QStringLiteral("New"));
    CHECK(m.fields[1].placeholder == QStringLiteral("Again"));
    CHECK(m.fields[1].hidden);
    const QString horse = QStringLiteral("horse");
    CHECK(desk.act(kEnter, { horse, QStringLiteral("horsf") }) == QStringLiteral("The two entries differ./1/1"));
    CHECK(desk.act(kEnter, { horse, QString() }) == QStringLiteral("The two entries differ./1/1"));
    CHECK(desk.act(1, { QString(33, u'é'), QString(33, u'é') })
          == QStringLiteral("That is too long: at most 64 bytes./2/-1"));
    CHECK(desk.act(1, { horse, horse }) == QStringLiteral("once 'horse'"));
    m = desk.show(NewSecretPrompt{ 3 });
    CHECK(m.title == QStringLiteral("Choose a TPM PIN"));
    CHECK(m.text.endsWith(QStringLiteral("Up to 32 characters.")));
    const QString pin(33, u'a');
    CHECK(desk.act(1, { pin, pin }) == QStringLiteral("That is too long: at most 32 bytes./2/-1"));
    CHECK(desk.act(1, { pin.left(32), pin.left(32) }) == QStringLiteral("once '%1'").arg(pin.left(32)));
}

TEST_CASE("Consent: who and what; always only when the core offers it")
{
    Desk desk;
    Model m = desk.show(ConsentPrompt{ "/usr/bin/balsa", "mail %1", 4 });
    CHECK(m.title == QStringLiteral("Release a secret"));
    CHECK(m.text == QStringLiteral("/usr/bin/balsa asks for the secret “mail %1”."));
    CHECK(buttons(m)
          == QStringList{ QStringLiteral("Deny"), QStringLiteral("Allow once"), QStringLiteral("Allow until locked") });
    CHECK(desk.act(1) == QStringLiteral("once"));
    const ConsentPrompt always{ "/usr/bin/balsa", "mail", 4, true };
    m = desk.show(always);
    REQUIRE(m.buttons.size() == 4);
    CHECK(m.buttons[3].text == QStringLiteral("Always for this program"));
    CHECK(m.buttons[3].role == Role::Alternative);
    CHECK(desk.act(3) == QStringLiteral("always"));
    desk.show(always);
    CHECK(desk.act(2) == QStringLiteral("until lock"));
    desk.show(always);
    CHECK(desk.act(4) == kNothingHappens); // no such button

    // "Always" from an earlier prompt with the same id, where it is not offered now: a no.
    const session::Answer stale = *m.press(3, {});
    desk.id = m.id - 1;
    desk.show(ConsentPrompt{ "/usr/bin/balsa", "mail", 4 });
    desk.channel->answer(stale);
    CHECK(desk.answer() == QStringLiteral("no"));
}

TEST_CASE("ConfirmSso, ManagerAccess, ConfirmEnrol, ShowSecret")
{
    Desk desk;
    Model m = desk.show(ConfirmSsoPrompt{ "/usr/bin/bsecret" });
    CHECK(m.text.startsWith(QStringLiteral("/usr/bin/bsecret asks to turn on single sign-on.")));
    CHECK(buttons(m) == QStringList{ QStringLiteral("Cancel"), QStringLiteral("Turn on") });
    CHECK(desk.act(1) == QStringLiteral("once"));
    m = desk.show(ManagerAccessPrompt{ "/usr/bin/bsecret-manager" });
    CHECK(m.text.startsWith(QStringLiteral("/usr/bin/bsecret-manager asks to see and change every program's secrets")));
    CHECK(buttons(m) == QStringList{ QStringLiteral("Deny"), QStringLiteral("Allow") });
    CHECK(desk.act(1) == QStringLiteral("once"));
    m = desk.show(ConfirmEnrolPrompt{ "/x", { { 2, "main" }, { 2, "" }, { 3, "" }, { 4, "" }, { 5, "" }, { 8, "" } } });
    CHECK(m.text
          == QStringLiteral("/x asks to create your B.Secret vault. It will open with:\n• the smart card “main”\n"
                            "• a smart card\n• this computer's TPM and a PIN\n• a passphrase\n• a recovery key\n"
                            "• an unknown custody (8)"));
    CHECK(desk.act(1) == QStringLiteral("once"));
    m = desk.show(ShowSecretPrompt{ 5, "AAAQ-EAYE" });
    CHECK(m.secret == QStringLiteral("AAAQ-EAYE"));
    CHECK(buttons(m) == QStringList{ QStringLiteral("Cancel"), QStringLiteral("I have written it down") });
    CHECK(desk.act(1) == QStringLiteral("once"));
}

TEST_CASE("ConfirmCustody: the custodies after the change, the removed ones, what a new master key asks for")
{
    using enum CustodyChange;
    Desk desk;
    ConfirmCustodyPrompt p{ "/m",
                            true,
                            { { Kept, 2, "work" }, { Kept, 5, "" }, { Added, 3, "" }, { Removed, 4, "" } } };
    CHECK(desk.show(p).text
          == QStringLiteral(
                  "/m asks to change what opens your secrets. They will open with, in this order:\n"
                  "• the smart card “work”\n• a recovery key\n• this computer's TPM and a PIN (new)\n"
                  "No longer: a passphrase.\n\nBecause something is removed, B.Secret makes a new master key. "
                  "It then asks for your recovery key, typed again, or a new one; a TPM PIN. A copy of the "
                  "old vault still opens with what opened it before."));
    CHECK(desk.act(1) == QStringLiteral("once"));
    // A recovery key that is new has nothing to retype; only cards: nothing is asked.
    p.lines = { { Added, 5, "" }, { Removed, 4, "" } };
    CHECK(desk.show(p).text.contains(QStringLiteral("It then asks for a new recovery key.")));
    p.lines = { { Kept, 2, "" }, { Removed, 4, "" } };
    CHECK_FALSE(desk.show(p).text.contains(QStringLiteral("It then asks")));
    p = { "/m", false, { { Kept, 2, "" }, { Added, 4, "" } } };
    CHECK_FALSE(desk.show(p).text.contains(QStringLiteral("master key")));
}

TEST_CASE("RecoveryChoice: the key kept, or no bytes for a new one; again says so")
{
    Desk desk;
    CHECK(desk.show(RecoveryChoicePrompt{ false }).error.isEmpty());
    const Model m = desk.show(RecoveryChoicePrompt{ true });
    CHECK(m.error == QStringLiteral("That is not your recovery key."));
    CHECK(buttons(m)
          == QStringList{ QStringLiteral("Cancel"), QStringLiteral("New key"), QStringLiteral("Keep this key") });
    CHECK(m.buttons[1].role == Role::Alternative);
    CHECK(desk.act(2, { QString() }) == kNothingHappens); // not a new key by accident
    CHECK(desk.act(kEnter, { QStringLiteral("ABCD") }) == QStringLiteral("once 'ABCD'"));
    desk.show(RecoveryChoicePrompt{ true });
    CHECK(desk.act(1, { QStringLiteral("typed") }) == QStringLiteral("once ''"));
}

TEST_CASE("CardSecret: the operation named, the value checked")
{
    Desk desk;
    using enum CardAction;
    using What = CardSecret;
    // The current PIN and PUK: 6 to 8 characters, whatever they are; the PUK's last try is warned about differently.
    Model m = desk.show(CardSecretPrompt{ "/m", ChangePin, What::Pin, 5 });
    CHECK(m.title == QStringLiteral("Change your card's PIN"));
    CHECK(m.text == QStringLiteral("/m asks to change your smart card's PIN. Type its current PIN. 5 tries left."));
    CHECK(m.fields[0].maxLength == 8);
    CHECK(buttons(m) == QStringList{ QStringLiteral("Cancel"), QStringLiteral("Next") });
    CHECK(desk.act(kEnter, { QStringLiteral("12345") }) == QStringLiteral("It has 6 to 8 characters./0/0"));
    CHECK(desk.act(kEnter, { QStringLiteral("éééé1") }) == QStringLiteral("It has 6 to 8 characters./0/0")); // 9 bytes
    CHECK(desk.act(kEnter, { QStringLiteral("12ab56") }) == QStringLiteral("once '12ab56'"));
    m = desk.show(CardSecretPrompt{ "/m", UnblockPin, What::Puk, 1 });
    CHECK(m.title == QStringLiteral("Unblock your card's PIN"));
    CHECK(m.text
          == QStringLiteral("/m asks to unblock your smart card's PIN with its PUK. Type its PUK. One try is left: "
                            "after a wrong one the card's keys can only be erased."));
    CHECK(m.fields[0].placeholder == QStringLiteral("PUK"));
    // The new ones: twice, digits only, under the operation's verb.
    m = desk.show(CardSecretPrompt{ "/m", UnblockPin, What::NewPin });
    CHECK(buttons(m).last() == QStringLiteral("Unblock"));
    m = desk.show(CardSecretPrompt{ "/m", ChangePuk, What::NewPuk });
    CHECK(m.title == QStringLiteral("Change your card's PUK"));
    CHECK(m.text.endsWith(QStringLiteral("Choose the new PUK: 6 to 8 digits.")));
    CHECK(buttons(m).last() == QStringLiteral("Change"));
    REQUIRE(m.fields.size() == 2);
    const QString letters = QStringLiteral("abcdef"), digits = QStringLiteral("24681357");
    CHECK(desk.act(kEnter, { digits, letters }) == QStringLiteral("The two entries differ./1/1"));
    CHECK(desk.act(kEnter, { letters, letters }) == QStringLiteral("Use 6 to 8 digits./0/0"));
    CHECK(desk.act(kEnter, { digits, digits }) == QStringLiteral("once '24681357'"));
    // The management key: hexadecimal, as long as the card's algorithm says.
    m = desk.show(CardSecretPrompt{ "/m", Generate, What::ManagementKey, -1, 0x8A, 0x03 });
    CHECK(m.text
          == QStringLiteral("/m asks to generate a new P-384 key in your smart card's slot 8A. The slot is empty; "
                            "nothing else on the card changes. Type the card's management key: 48 hexadecimal digits "
                            "(3DES)."));
    CHECK(m.fields[0].maxLength == 64);
    CHECK(buttons(m).last() == QStringLiteral("Generate"));
    const QString hex = QStringLiteral("0102030405060a0F").repeated(4);
    const QString wrong = QStringLiteral("Type 48 hexadecimal digits (0-9, A-F)./0/0");
    CHECK(desk.act(kEnter, { hex.left(47) }) == wrong);
    CHECK(desk.act(kEnter, { hex }) == wrong);
    CHECK(desk.act(kEnter, { u'g' + hex.left(47) }) == wrong);
    CHECK(desk.act(kEnter, { hex.left(48) }) == QStringLiteral("once '%1'").arg(hex.left(48)));
    for (const auto &[alg, length, name] : { std::tuple{ uint8_t(0x08), 32, "32 hexadecimal digits (AES-128)" },
                                             std::tuple{ uint8_t(0x0A), 48, "48 hexadecimal digits (AES-192)" },
                                             std::tuple{ uint8_t(0x0C), 64, "64 hexadecimal digits (AES-256)" } }) {
        CHECK(desk.show(CardSecretPrompt{ "/m", Generate, What::ManagementKey, -1, 0x84, alg })
                      .text.contains(QString::fromUtf8(name)));
        CHECK(desk.act(1, { hex.left(length) }) == QStringLiteral("once '%1'").arg(hex.left(length)));
    }
    // An algorithm nobody knows here: whole bytes.
    desk.show(CardSecretPrompt{ "/m", Generate, What::ManagementKey, -1, 0x84, 0x11 });
    CHECK(desk.act(1, { hex.left(9) }) == QStringLiteral("Type hexadecimal digits (0-9, A-F)./0/0"));
    CHECK(desk.act(1, { hex.left(10) }) == QStringLiteral("once '%1'").arg(hex.left(10)));
}

TEST_CASE("Ask: who asks in B.Secret's words, the program's own text and labels, an empty answer")
{
    Desk desk;
    AskPrompt p = ask(AskKind::Secret);
    p.reported = "process 4242 (uid 1000) on dragon";
    p.title = "Title";
    p.prompt = "Pass:";
    Model m = desk.show(p);
    CHECK(m.title == QStringLiteral("A program asks"));
    CHECK(m.from
          == QStringLiteral("/usr/bin/ssh-add, started by /usr/bin/bash, asks:\nIt says it asks for process 4242 (uid "
                            "1000) on dragon.\n(through /usr/bin/bsecret-askpass)"));
    CHECK(m.text == QStringLiteral("Title\nEnter passphrase:"));
    CHECK(m.fields[0].placeholder == QStringLiteral("Pass:"));
    CHECK(m.fields[0].maxLength == 255);
    CHECK(buttons(m) == QStringList{ QStringLiteral("Cancel"), QStringLiteral("OK") });
    CHECK(desk.act(kEnter, { QString(128, u'é') }) == QStringLiteral("That is too long: at most 255 bytes./2/-1"));
    CHECK(desk.act(kEnter, { QString() }) == QStringLiteral("once ''"));

    p = ask(AskKind::Secret);
    p.requester = p.starter = p.starterName = {};
    p.requesterName = "gpg-agent";
    CHECK(desk.show(p).from.startsWith(
            QStringLiteral("A program that cannot be identified (it calls itself “gpg-agent”) asks:")));
    p.requesterName = {};
    CHECK(desk.show(p).from.startsWith(QStringLiteral("A program that cannot be identified asks:")));

    CHECK_FALSE(desk.show(ask(AskKind::Text)).fields[0].hidden);
    CHECK(desk.show(ask(AskKind::NewSecret)).fields.size() == 2);
    CHECK(desk.act(kEnter, { QStringLiteral("ab"), QStringLiteral("ac") })
          == QStringLiteral("The two entries differ./1/1"));
    CHECK(desk.act(kEnter, { QStringLiteral("ab"), QStringLiteral("ab") }) == QStringLiteral("once 'ab'"));

    p = ask(AskKind::Confirm);
    p.ok = "Take it";
    p.cancel = "Another";
    m = desk.show(p);
    CHECK(m.fields.isEmpty());
    CHECK(buttons(m) == QStringList{ QStringLiteral("Another"), QStringLiteral("Take it") });
    CHECK(desk.act(1) == QStringLiteral("once ''"));
    CHECK(buttons(desk.show(ask(AskKind::Message))) == QStringList{ QStringLiteral("OK") });
    CHECK(desk.act(0) == QStringLiteral("once ''"));
}

TEST_CASE("SshSign: the host only when confirmed, the PIN when asked, until locked when offered")
{
    Desk desk;
    Model m = desk.show(ssh(false, true));
    CHECK(m.from
          == QStringLiteral("/usr/bin/ssh, started by /usr/bin/bash, wants to log in as “bogdan” to blade with the key "
                            "‘PIV AUTH’.\nHost key: SHA256:abc"));
    CHECK(m.text.isEmpty());
    CHECK(m.fields.isEmpty());
    CHECK(desk.act(2) == QStringLiteral("until lock"));

    SshSignPrompt p = ssh(true, true);
    p.host = p.key = p.starter = p.starterName = {};
    m = desk.show(p);
    CHECK(m.from
          == QStringLiteral(
                  "/usr/bin/ssh wants to log in as “bogdan” to a host that known_hosts does not confirm, with "
                  "your card's key.\nHost key: SHA256:abc"));
    CHECK(m.text == QStringLiteral("Type the card's PIN to allow it. 4 tries left."));
    const QString wrong = QStringLiteral("The card's PIN has 6 to 8 characters./2/0");
    CHECK(desk.act(kEnter, { QString() }) == kNothingHappens);
    CHECK(desk.act(1, { QString() }) == wrong); // the button says what it wants
    CHECK(desk.act(kEnter, { QStringLiteral("12345") }) == wrong);
    CHECK(desk.act(kEnter, { QStringLiteral("123456") }) == QStringLiteral("once '123456'"));
    desk.show(p);
    CHECK(desk.act(2, { QStringLiteral("123456") }) == QStringLiteral("until lock '123456'"));
    CHECK(desk.show(ssh(true, false)).buttons.size() == 2);
}

TEST_CASE("The channel: one answer per prompt, the lock state, a core that goes away")
{
    Desk desk;
    CHECK(desk.channel->isLocked());
    desk.send(0, StateNote{ false });
    REQUIRE(waitFor([&] { return desk.locks.size() == 1; }));
    CHECK_FALSE(desk.channel->isLocked());

    const Model m = desk.show(UnlockPrompt{ 2, "main", 5 });
    CHECK(desk.act(1, { QStringLiteral("123456") }) == QStringLiteral("once '123456'"));
    desk.channel->answer(*m.press(1, { QStringLiteral("again") })); // answered already
    CHECK(desk.answer() == QStringLiteral("nothing"));
    desk.show(UnlockPrompt{ 2, "main", 5 });
    desk.channel->answer(*m.press(1, { QStringLiteral("late") })); // to an earlier prompt
    CHECK(desk.answer() == QStringLiteral("nothing"));

    CHECK(desk.withdrawn == 0);
    desk.hangUp();
    REQUIRE(waitFor([&] { return desk.withdrawn == 1; }));
    CHECK(desk.channel->isLocked());
    CHECK(desk.locks == QList<bool>{ false, true });
    desk.channel->answer(desk.prompts.last().cancel()); // nowhere to go, no harm
}

TEST_CASE("A channel destroyed with a prompt up closes its end and tells nobody")
{
    Desk desk;
    desk.send(0, StateNote{ false });
    desk.show(UnlockPrompt{ 2, "main", 5 });
    int signalled = 0;
    QObject receiver; // outlives the channel, as a shell does
    QObject::connect(desk.channel.get(), &Channel::withdrawn, &receiver, [&] { ++signalled; });
    QObject::connect(desk.channel.get(), &Channel::lockedChanged, &receiver, [&] { ++signalled; });
    desk.channel.reset();
    CHECK(signalled == 0);
    uint8_t byte;
    CHECK(recv(desk.core, &byte, 1, MSG_DONTWAIT) == 0); // end of file: the core sees it and ends
}

TEST_CASE("The launch question is answered from the desktop's records, without a prompt")
{
    Desk desk;
    const auto program = [&](uint64_t inode) {
        desk.send(++desk.id, LaunchQuery{ inode });
        REQUIRE(waitFor([&] { return !desk.packet().empty(); }));
        const auto a = decodeAnswer(desk.received);
        REQUIRE(a);
        CHECK(a->header.type == kLaunchQuery);
        CHECK(a->header.id == desk.id);
        return std::string(std::get<LaunchAnswer>(a->answer).program);
    };
    CHECK(program(1).empty()); // no records at all
    desk.channel->setLaunchLookup([](quint64 inode) {
        return inode == 0x5150 ? QStringLiteral("/usr/bin/balsa") : inode == 2 ? QString(5000, u'x') : QString();
    });
    CHECK(program(0x5150) == "/usr/bin/balsa");
    CHECK(program(1).empty());
    CHECK(program(2).empty()); // longer than the protocol takes
    CHECK(desk.prompts.isEmpty());
}

TEST_CASE("A message the library cannot read is refused, so the core does not wait for ever")
{
    Desk desk;
    const auto refusal = [&](ByteView message) {
        desk.raw(message);
        REQUIRE(waitFor([&] { return !desk.packet().empty(); }));
        Reader in(desk.received);
        const auto header = wire::readHeader(in);
        REQUIRE(header);
        const auto status = wire::readStatus(in);
        REQUIRE(status);
        REQUIRE(*status);
        return std::pair(header->type, (*status)->code);
    };
    // A newer core's prompt type, then a Consent cut short.
    CHECK(refusal(Bytes{ 0xFF, 0x02, 0, 0, 9, 0, 0, 0, 1, 2, 3 }) == std::pair(uint16_t(0x82FF), Errc::Unsupported));
    CHECK(refusal(Bytes{ 0x01, 0x02, 0, 0, 9, 0, 0, 0, 1 }) == std::pair(uint16_t(0x8201), Errc::Malformed));
    CHECK(desk.prompts.isEmpty());
    desk.raw(Bytes{ 1, 2, 3 }); // not even a header: nothing to answer
    desk.show(ConfirmSsoPrompt{ "/x" }); // and the channel still works
    CHECK(desk.act(1) == QStringLiteral("once"));
}

namespace {

// A stand-in for bsecret-core: a shell script in a directory of its own, which is also its HOME.
struct ScriptedCore
{
    QTemporaryDir home;
    QProcessEnvironment environment;

    explicit ScriptedCore(const QByteArray &script)
    {
        QFile file(program());
        REQUIRE(file.open(QIODevice::WriteOnly));
        file.write("#!/bin/sh\necho run >> \"$HOME/runs\"\n" + script + '\n');
        file.close();
        REQUIRE(file.setPermissions(QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
        environment.insert(QStringLiteral("HOME"), home.path());
    }
    QString program() const { return home.filePath(QStringLiteral("core")); }
    QByteArray read(const char *name) const
    {
        QFile file(home.filePath(QString::fromUtf8(name)));
        return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
    }
    int runs() const { return int(read("runs").count("run")); }
};

const Channel::Restarts kFast{ 5, std::chrono::seconds(30), std::chrono::milliseconds(20) };

} // namespace

TEST_CASE("The core gets its channel as fd 3, no other descriptor and only the environment it accepts")
{
    ScriptedCore core("ls -l /proc/self/fd > \"$HOME/fds\"\nenv > \"$HOME/env.tmp\"\nmv \"$HOME/env.tmp\" "
                      "\"$HOME/env\"\nexit 0");
    const QString secrets = core.home.filePath(QStringLiteral("secrets"));
    const int leaked = ::open(secrets.toUtf8().constData(), O_RDWR | O_CREAT, 0600); // no close-on-exec, on purpose
    REQUIRE(leaked > 3);
    for (const char *name : { "LD_PRELOAD", "SSH_AUTH_SOCK", "QT_PLUGIN_PATH" })
        core.environment.insert(QString::fromUtf8(name), QStringLiteral("/nonexistent"));
    core.environment.insert(QStringLiteral("LC_ALL"), QStringLiteral("C"));
    core.environment.insert(QStringLiteral("BSECRET_SSH_AGENT"), QStringLiteral("1"));
    core.environment.insert(QStringLiteral("XDG_RUNTIME_DIR"), core.home.path());
    Channel channel(core.program(), core.environment);
    channel.start();
    REQUIRE(waitFor([&] { return !core.read("env").isEmpty(); }));
    ::close(leaked);

    const QString fds = QString::fromUtf8(core.read("fds"));
    INFO(fds);
    CHECK(fds.contains(QRegularExpression(QStringLiteral(" 3 -> '?socket:"))));
    CHECK_FALSE(fds.contains(secrets));
    const QByteArray env = core.read("env");
    INFO(env.constData());
    for (const char *kept : { "HOME=", "LC_ALL=C", "BSECRET_SSH_AGENT=1", "XDG_RUNTIME_DIR=" })
        CHECK(env.contains(kept));
    for (const char *dropped : { "LD_PRELOAD", "SSH_AUTH_SOCK", "QT_PLUGIN_PATH", "DISPLAY" })
        CHECK_FALSE(env.contains(dropped));
}

TEST_CASE("A core that dies is started again; one that ends on purpose, or cannot start, is not")
{
    SUBCASE("killed, or an unknown exit status: again, five quick deaths at most")
    {
        for (const char *death : { "kill -KILL $$", "exit 3" }) {
            ScriptedCore core(death);
            Channel channel(core.program(), core.environment);
            channel.setRestarts(kFast);
            channel.start();
            REQUIRE(waitFor([&] { return core.runs() == 5; }));
            pause(150);
            CHECK(core.runs() == 5);
            channel.start(); // asked again: counted anew
            CHECK(waitFor([&] { return core.runs() == 10; }));
        }
    }
    SUBCASE("a death after a while is not a quick one")
    {
        ScriptedCore core("exit 3");
        Channel channel(core.program(), core.environment);
        channel.setRestarts({ 2, std::chrono::milliseconds(0), std::chrono::milliseconds(5) });
        channel.start();
        CHECK(waitFor([&] { return core.runs() > 6; }));
    }
    SUBCASE("exit status 0, 1 and 2 are final")
    {
        for (const char *code : { "0", "1", "2" }) {
            ScriptedCore core(QByteArray("exit ") + code);
            Channel channel(core.program(), core.environment);
            channel.setRestarts(kFast);
            channel.start();
            REQUIRE(waitFor([&] { return core.runs() == 1; }));
            pause(150);
            CHECK(core.runs() == 1);
        }
    }
    SUBCASE("a program that is not there")
    {
        Channel channel(QStringLiteral("/nonexistent/bsecret-core"), {});
        int withdrawn = 0;
        QObject::connect(&channel, &Channel::withdrawn, &channel, [&] { ++withdrawn; });
        channel.start();
        pause(50);
        CHECK(channel.isLocked());
        CHECK(withdrawn == 0);
    }
}

TEST_CASE("A restarted core has a channel of its own, and only the desktop's descriptors of it are closed")
{
    // Says it is unlocked and asks on its first run, then dies; the second run asks again and waits. The messages are
    // a StateNote (unlocked) and a ConfirmSso from "/x", as the codec writes them.
    ScriptedCore core("printf '\\002\\002\\000\\000\\000\\000\\000\\000\\000' >&3\n"
                      "printf '\\011\\002\\000\\000\\001\\000\\000\\000\\002\\000/x' >&3\n"
                      "[ $(grep -c run \"$HOME/runs\") -gt 1 ] && exec cat <&3 >/dev/null\n"
                      "while [ ! -e \"$HOME/die\" ]; do sleep 0.02; done; kill -KILL $$");
    Channel channel(core.program(), core.environment);
    channel.setRestarts(kFast);
    int prompts = 0, withdrawn = 0;
    QObject::connect(&channel, &Channel::prompted, &channel, [&](const Model &m) {
        ++prompts;
        CHECK(m.type == kConfirmSsoPrompt);
    });
    QObject::connect(&channel, &Channel::withdrawn, &channel, [&] { ++withdrawn; });
    channel.start();
    REQUIRE(waitFor([&] { return prompts == 1; }));
    CHECK_FALSE(channel.isLocked());
    // Every number the core's end may have had in this process is in use by something else now.
    std::vector<int> mine;
    for (int i = 0; i < 16; ++i)
        mine.push_back(::open("/dev/null", O_RDONLY | O_CLOEXEC));
    REQUIRE(QDir(core.home.path()).mkdir(QStringLiteral("die")));
    REQUIRE(waitFor([&] { return prompts == 2; }));
    CHECK(withdrawn == 1);
    CHECK_FALSE(channel.isLocked());
    for (const int fd : mine) {
        CHECK(fcntl(fd, F_GETFD) != -1);
        ::close(fd);
    }
}

TEST_CASE("The real bsecret-core and bsecret client, answered as a desktop does")
{
    // Software custodies only: never the machine's card or TPM.
    const auto program = [](const char *variable, const char *built) {
        const char *env = std::getenv(variable);
        return QString::fromUtf8(env ? env : built);
    };
    QTemporaryDir root;
    const QString run = root.filePath(QStringLiteral("run"));
    REQUIRE(QDir().mkdir(run));
    REQUIRE(QFile::setPermissions(run, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
    // The audit lines to stderr, not to the journal of whoever runs the tests: the channel drops the variable.
    ScriptedCore core("BSECRET_AUDIT=stderr exec " + program("BSECRET_TEST_CORE", BSECRET_TEST_CORE).toUtf8()
                      + " 2>\"$HOME/audit\"");
    core.environment.insert(QStringLiteral("XDG_RUNTIME_DIR"), run);
    core.environment.insert(QStringLiteral("XDG_DATA_HOME"), root.filePath(QStringLiteral("data")));
    Channel channel(core.program(), core.environment);
    QList<uint16_t> seen;
    QString recoveryKey;
    QObject::connect(&channel, &Channel::prompted, &channel, [&](const Model &m) {
        seen.append(m.type);
        if (!m.secret.isEmpty())
            recoveryKey = m.secret;
        const bool unlock = m.type == kUnlockPrompt; // with the first custody, the recovery key
        const QStringList typed(m.fields.size(), unlock ? recoveryKey : QStringLiteral("a long passphrase"));
        const auto answer = m.press(m.enter, typed);
        REQUIRE(answer);
        channel.answer(*answer);
    });
    channel.start();
    REQUIRE(waitFor([&] { return QFile::exists(run + QStringLiteral("/bsecret/socket")); }));

    const auto client = [&](const QStringList &arguments) {
        QProcess process;
        QProcessEnvironment environment;
        environment.insert(QStringLiteral("XDG_RUNTIME_DIR"), run);
        process.setProcessEnvironment(environment);
        process.start(program("BSECRET_TEST_CLI", BSECRET_TEST_CLI), arguments);
        // Not waitForFinished(): the prompts come through this process's event loop.
        REQUIRE(waitFor([&] { return process.state() == QProcess::NotRunning; }, 20'000));
        CHECK(process.exitCode() == 0);
        return QString::fromUtf8(process.readAllStandardOutput() + process.readAllStandardError());
    };
    client({ QStringLiteral("enrol"), QStringLiteral("--recovery"), QStringLiteral("--passphrase") });
    CHECK(seen == QList<uint16_t>{ kConfirmEnrolPrompt, kShowSecretPrompt, kNewSecretPrompt });
    CHECK(recoveryKey.size() == 32);
    CHECK(waitFor([&] { return !channel.isLocked(); }));
    client({ QStringLiteral("lock") });
    CHECK(waitFor([&] { return channel.isLocked(); }));
    client({ QStringLiteral("search") }); // needs the vault open
    CHECK(seen.mid(3) == QList<uint16_t>{ kUnlockPrompt });
    CHECK(waitFor([&] { return !channel.isLocked(); }));
    CHECK(core.runs() == 1);
}

TEST_CASE("The mark: in range, a colour and words for each")
{
    CHECK(session::Mark{ session::Mark::Star, 5 }.description() == QStringLiteral("a blue star"));
    CHECK(session::Mark{ session::Mark::Star, 5 }.rgb() == 0x1f5fd6);
    QStringList words;
    for (int shape = 0; shape < session::Mark::kShapes; ++shape)
        for (int colour = 0; colour < session::Mark::kColours; ++colour)
            words.append(session::Mark{ shape, colour }.description());
    CHECK(words.removeDuplicates() == 0);
    for (int i = 0; i < 100; ++i) {
        const auto mark = session::Mark::random();
        CHECK((mark.shape >= 0 && mark.shape < session::Mark::kShapes));
        CHECK((mark.colour >= 0 && mark.colour < session::Mark::kColours));
    }
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    doctest::Context context(argc, argv);
    return context.run();
}
