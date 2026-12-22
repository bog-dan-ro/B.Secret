// SPDX-License-Identifier: LGPL-3.0-or-later
// B.Secret's wording and what each prompt accepts, once for every desktop (docs/session.md).
#include "session/Texts.hpp"

#include <QCoreApplication>

#include <utility>

namespace bsecret::session {

namespace {

constexpr int kMinCardPin = 6; // a PIV PIN or PUK
constexpr int kMaxCardPin = 8;
constexpr int kMaxTpmPin = 32; // a TPM authValue is at most a SHA-256 digest

constexpr uint16_t kCard = 2; // the recipient types (docs/vault-format.md)
constexpr uint16_t kTpm = 3;
constexpr uint16_t kPassphrase = 4;
constexpr uint16_t kRecovery = 5;

using Role = Prompt::Role;
using Characters = Prompt::Check::Characters;

constexpr auto kDeny = uint8_t(proto::Consent::Deny);
constexpr auto kOnce = uint8_t(proto::Consent::AllowOnce);
constexpr auto kUntilLock = uint8_t(proto::Consent::AllowUntilLock);
constexpr auto kAlways = uint8_t(proto::Consent::AllowAlways);

QString q(std::string_view text)
{
    return QString::fromUtf8(text.data(), qsizetype(text.size()));
}

struct Texts
{
    Q_DECLARE_TR_FUNCTIONS(BSecretPrompt)

public:
    static void choices(Prompt &m, const QString &no, const QString &yes, bool takesFields = false)
    {
        m.buttons = { { no, Role::No, kDeny, false }, { yes, Role::Yes, kOnce, takesFields } };
        m.enter = 1;
    }

    static QString custodyName(uint16_t custody, std::string_view label)
    {
        switch (custody) {
        case kCard:
            return label.empty() ? tr("a smart card") : tr("the smart card “%1”").arg(q(label));
        case kTpm:
            return tr("this computer's TPM and a PIN");
        case kPassphrase:
            return tr("a passphrase");
        case kRecovery:
            return tr("a recovery key");
        default:
            return tr("an unknown custody (%1)").arg(custody);
        }
    }

    // " One try is left ...", or nothing when the count is not known.
    static QString triesLeft(int tries, const QString &last)
    {
        if (tries == 1)
            return QLatin1Char(' ') + last;
        return tries > 1 ? QLatin1Char(' ') + tr("%1 tries left.").arg(tries) : QString();
    }
    static QString cardTriesLeft(int tries) { return triesLeft(tries, tr("One try is left before the card locks.")); }

    // A requester or a starter: its executable, or the name it gives itself.
    static QString who(std::string_view exe, std::string_view name)
    {
        if (!exe.empty())
            return q(exe);
        return name.empty() ? tr("a program that cannot be identified")
                            : tr("a program that cannot be identified (it calls itself “%1”)").arg(q(name));
    }

    static QString tooLong(int limit) { return tr("That is too long: at most %1 bytes.").arg(limit); }

    static void fill(Prompt &m, const proto::UnlockPrompt &p)
    {
        m.title = tr("Unlock your secrets");
        switch (p.custody) {
        case kCard:
            m.text = (p.label.empty() ? tr("Insert your smart card and type its PIN.")
                                      : tr("Insert the smart card “%1” and type its PIN.").arg(q(p.label)))
                    + cardTriesLeft(p.tries);
            break;
        case kTpm:
            m.text = tr("Type the PIN of your secrets on this computer's TPM.");
            break;
        case kPassphrase:
            m.text = tr("Type your B.Secret passphrase.");
            break;
        case kRecovery:
            m.text = tr("Type your recovery key.");
            break;
        default:
            m.text = tr("Type the secret that opens your vault.");
            break;
        }
        m.fields = { { p.custody == kCard ? tr("PIN") : QString() } };
        choices(m, tr("Cancel"), tr("Unlock"), true);
    }

    static void fill(Prompt &m, const proto::NewSecretPrompt &p)
    {
        const bool tpm = p.custody == kTpm;
        const int limit = tpm ? kMaxTpmPin : int(proto::kMaxPin);
        m.title = tpm ? tr("Choose a TPM PIN") : tr("Choose a passphrase");
        m.text = tpm ? tr("This PIN and this computer's TPM will open your secrets. Up to %1 characters.").arg(limit)
                     : tr("This passphrase opens your secrets without the card. Make it long: it is checked slowly on "
                          "purpose.");
        m.fields = { { tr("New") }, { tr("Again") } };
        choices(m, tr("Cancel"), tr("OK"), true);
        m.check.max = limit;
        m.check.refusal.error = tooLong(limit);
    }

    static void fill(Prompt &m, const proto::ConsentPrompt &p)
    {
        m.title = tr("Release a secret");
        m.text = tr("%1 asks for the secret “%2”.").arg(q(p.exe), q(p.label));
        choices(m, tr("Deny"), tr("Allow once"));
        m.buttons.append({ tr("Allow until locked"), Role::Alternative, kUntilLock });
        // Single sign-on is on and the desktop started this very program from the applications menu, untampered.
        if (p.always)
            m.buttons.append({ tr("Always for this program"), Role::Alternative, kAlways });
    }

    static void fill(Prompt &m, const proto::ConfirmSsoPrompt &p)
    {
        m.title = tr("Turn on single sign-on");
        m.text = tr("%1 asks to turn on single sign-on. A program you then allow “always” gets that secret without "
                    "asking, while your secrets are unlocked — if B.QS started it from the applications menu and "
                    "nothing traces it or loaded code into it from a place you can write. Turn it off with “bsecret "
                    "sso off”.")
                         .arg(q(p.exe));
        choices(m, tr("Cancel"), tr("Turn on"));
    }

    static void fill(Prompt &m, const proto::ManagerAccessPrompt &p)
    {
        m.title = tr("Open the secrets manager");
        m.text = tr("%1 asks to see and change every program's secrets, their values included, until your secrets are "
                    "locked again.")
                         .arg(q(p.exe));
        choices(m, tr("Deny"), tr("Allow"));
    }

    static void fill(Prompt &m, const proto::ConfirmCustodyPrompt &p)
    {
        m.title = tr("Change what opens your secrets");
        m.text = tr("%1 asks to change what opens your secrets. They will open with, in this order:").arg(q(p.exe));
        QStringList removed;
        for (const proto::CustodyLine &line : p.lines) {
            const QString name = custodyName(line.custody, line.label);
            if (line.change == proto::CustodyChange::Removed)
                removed.append(name);
            else
                m.text += QStringLiteral("\n• ") + name
                        + (line.change == proto::CustodyChange::Added ? QLatin1Char(' ') + tr("(new)") : QString());
        }
        if (!removed.isEmpty())
            m.text += QLatin1Char('\n') + tr("No longer: %1.").arg(removed.join(QStringLiteral(", ")));
        if (p.rotate)
            m.text += QStringLiteral("\n\n") + newMasterKey(p);
        choices(m, tr("Cancel"), tr("Change"));
    }

    // Through a new master key every custody but a card is made again (core/Custody.cpp).
    static QString newMasterKey(const proto::ConfirmCustodyPrompt &p)
    {
        const bool hadRecovery = std::ranges::any_of(p.lines, [](const proto::CustodyLine &line) {
            return line.custody == kRecovery && line.change != proto::CustodyChange::Added;
        });
        QStringList next;
        for (const proto::CustodyLine &line : p.lines) {
            if (line.change == proto::CustodyChange::Removed)
                continue;
            if (line.custody == kTpm)
                next.append(tr("a TPM PIN"));
            else if (line.custody == kPassphrase)
                next.append(tr("a passphrase"));
            else if (line.custody == kRecovery)
                next.append(hadRecovery ? tr("your recovery key, typed again, or a new one")
                                        : tr("a new recovery key"));
        }
        QString text = tr("Because something is removed, B.Secret makes a new master key.");
        if (!next.isEmpty())
            text += QLatin1Char(' ') + tr("It then asks for %1.").arg(next.join(QStringLiteral("; ")));
        return text + QLatin1Char(' ') + tr("A copy of the old vault still opens with what opened it before.");
    }

    // The management key's length in hexadecimal digits and its cipher, by its PIV algorithm; 0 for an unknown one.
    static std::pair<int, QString> managementKey(uint8_t algorithm)
    {
        switch (algorithm) {
        case 0x03:
            return { 48, QStringLiteral("3DES") };
        case 0x08:
            return { 32, QStringLiteral("AES-128") };
        case 0x0A:
            return { 48, QStringLiteral("AES-192") };
        case 0x0C:
            return { 64, QStringLiteral("AES-256") };
        default:
            return { 0, {} };
        }
    }

    // What the operation is, then the value asked: the first prompt of an operation is its confirmation.
    static void fill(Prompt &m, const proto::CardSecretPrompt &p)
    {
        const QString exe = q(p.exe);
        switch (p.action) {
        case proto::CardAction::ChangePin:
            m.title = tr("Change your card's PIN");
            m.text = tr("%1 asks to change your smart card's PIN.").arg(exe);
            break;
        case proto::CardAction::ChangePuk:
            m.title = tr("Change your card's PUK");
            m.text = tr("%1 asks to change your smart card's PUK.").arg(exe);
            break;
        case proto::CardAction::UnblockPin:
            m.title = tr("Unblock your card's PIN");
            m.text = tr("%1 asks to unblock your smart card's PIN with its PUK.").arg(exe);
            break;
        case proto::CardAction::Generate:
            m.title = tr("Generate a key on your card");
            m.text = tr("%1 asks to generate a new P-384 key in your smart card's slot %2. The slot is empty; nothing "
                        "else on the card changes.")
                             .arg(exe, QStringLiteral("%1").arg(p.slot, 2, 16, QLatin1Char('0')).toUpper());
            break;
        }
        m.text += QLatin1Char(' ');

        m.check = { kMinCardPin, kMaxCardPin, 1, Characters::Any, { {}, 0, 0 } };
        const auto current = [&](const QString &placeholder) {
            m.fields = { { placeholder, kMaxCardPin } };
            m.check.refusal.error = tr("It has %1 to %2 characters.").arg(kMinCardPin).arg(kMaxCardPin);
            choices(m, tr("Cancel"), tr("Next"), true); // the new value's prompt follows, with the verb
        };
        const auto fresh = [&] {
            m.fields = { { tr("New"), kMaxCardPin }, { tr("Again"), kMaxCardPin } };
            m.check.characters = Characters::Digits;
            m.check.refusal.error = tr("Use %1 to %2 digits.").arg(kMinCardPin).arg(kMaxCardPin);
            choices(m, tr("Cancel"), p.action == proto::CardAction::UnblockPin ? tr("Unblock") : tr("Change"), true);
        };
        switch (p.what) {
        case proto::CardSecret::Pin:
            m.text += tr("Type its current PIN.") + cardTriesLeft(p.tries);
            current(tr("PIN"));
            break;
        case proto::CardSecret::Puk:
            m.text += tr("Type its PUK.")
                    + triesLeft(p.tries, tr("One try is left: after a wrong one the card's keys can only be erased."));
            current(tr("PUK"));
            break;
        case proto::CardSecret::NewPin:
            m.text += tr("Choose the new PIN: 6 to 8 digits.");
            fresh();
            break;
        case proto::CardSecret::NewPuk:
            m.text += tr("Choose the new PUK: 6 to 8 digits.");
            fresh();
            break;
        case proto::CardSecret::ManagementKey: {
            const auto [digits, cipher] = managementKey(p.alg);
            m.text += digits ? tr("Type the card's management key: %1 hexadecimal digits (%2).").arg(digits).arg(cipher)
                             : tr("Type the card's management key in hexadecimal digits.");
            m.fields = { { tr("Management key") } };
            m.check = { digits ? digits : 2, digits, 2, Characters::Hex, { {}, 0, 0 } };
            m.check.refusal.error = digits ? tr("Type %1 hexadecimal digits (0-9, A-F).").arg(digits)
                                           : tr("Type hexadecimal digits (0-9, A-F).");
            choices(m, tr("Cancel"), tr("Generate"), true);
            break;
        }
        }
    }

    static void fill(Prompt &m, const proto::RecoveryChoicePrompt &p)
    {
        m.title = tr("Keep your recovery key?");
        m.text = tr("B.Secret makes a new master key for your secrets. Type your recovery key to keep it, or get a new "
                    "one, shown once for you to write down.");
        if (p.again)
            m.error = tr("That is not your recovery key.");
        m.fields = { { tr("Recovery key") } };
        m.buttons = { { tr("Cancel"), Role::No, kDeny },
                      { tr("New key"), Role::Alternative, kOnce }, // no bytes: a new key
                      { tr("Keep this key"), Role::Yes, kOnce, true } };
        m.enter = 2;
    }

    static void fill(Prompt &m, const proto::ConfirmEnrolPrompt &p)
    {
        m.title = tr("Create your secrets vault");
        m.text = tr("%1 asks to create your B.Secret vault. It will open with:").arg(q(p.exe));
        for (const proto::EnrolItem &item : p.items)
            m.text += QStringLiteral("\n• ") + custodyName(item.custody, item.label);
        choices(m, tr("Cancel"), tr("Create"));
    }

    static void fill(Prompt &m, const proto::ShowSecretPrompt &p)
    {
        m.title = tr("Your recovery key");
        m.text = tr(
                "Write this key down and keep it away from this computer. It opens your secrets without the card. It "
                "is shown only this once.");
        m.secret = q(p.text);
        choices(m, tr("Cancel"), tr("I have written it down"));
    }

    // Another program's question: who asks, in B.Secret's words, then the program's own text as a quotation.
    static void fill(Prompt &m, const proto::AskPrompt &p)
    {
        m.marked = false;
        m.quoted = true;
        m.title = tr("A program asks");
        const QString requester = who(p.requester, p.requesterName);
        m.from = p.starter.empty() && p.starterName.empty()
                ? tr("%1 asks:").arg(requester)
                : tr("%1, started by %2, asks:").arg(requester, who(p.starter, p.starterName));
        if (!p.reported.empty())
            m.from += QLatin1Char('\n') + tr("It says it asks for %1.").arg(q(p.reported));
        m.from += QLatin1Char('\n') + tr("(through %1)").arg(q(p.exe));
        m.from[0] = m.from[0].toUpper(); // "A program that cannot be identified ..." opens the sentence

        m.text = q(p.title);
        if (!p.title.empty() && !p.description.empty())
            m.text += QLatin1Char('\n');
        m.text += q(p.description);

        const QString ok = p.ok.empty() ? tr("OK") : q(p.ok);
        const QString no = p.cancel.empty() ? tr("Cancel") : q(p.cancel);
        constexpr int limit = proto::kMaxAskAnswer;
        m.check = { 0, limit, 1, Characters::Any, { tooLong(limit) } };
        switch (p.kind) {
        case proto::AskKind::Secret:
        case proto::AskKind::NewSecret:
        case proto::AskKind::Text:
            m.fields = { { q(p.prompt), limit, p.kind != proto::AskKind::Text } };
            if (p.kind == proto::AskKind::NewSecret)
                m.fields.append({ tr("Again"), limit });
            choices(m, no, ok, true);
            break;
        case proto::AskKind::Confirm:
            choices(m, no, ok);
            break;
        case proto::AskKind::Message:
            m.buttons = { { ok, Role::Yes, kOnce } };
            break;
        }
    }

    // A signature for ssh: the host by name only when B.Secret confirmed it, and always by its key's fingerprint.
    static void fill(Prompt &m, const proto::SshSignPrompt &p)
    {
        m.title = tr("An SSH login with your smart card");
        const QString key = p.key.empty() ? tr("your card's key") : tr("the key ‘%1’").arg(q(p.key));
        const QString program = p.starter.empty() && p.starterName.empty()
                ? q(p.exe)
                : tr("%1, started by %2,").arg(q(p.exe), who(p.starter, p.starterName));
        m.from = p.host.empty()
                ? tr("%1 wants to log in as “%2” to a host that known_hosts does not confirm, with %3.")
                          .arg(program, q(p.user), key)
                : tr("%1 wants to log in as “%2” to %3 with %4.").arg(program, q(p.user), q(p.host), key);
        m.from += QLatin1Char('\n') + tr("Host key: %1").arg(q(p.fingerprint));
        choices(m, tr("Deny"), tr("Allow once"), p.askPin);
        if (p.untilLock)
            m.buttons.append({ tr("Allow until locked"), Role::Alternative, kUntilLock, p.askPin });
        if (!p.askPin)
            return;
        m.text = tr("Type the card's PIN to allow it.") + cardTriesLeft(p.tries);
        m.fields = { { tr("PIN"), kMaxCardPin } };
        m.check = { kMinCardPin,
                    kMaxCardPin,
                    1,
                    Characters::Any,
                    { tr("The card's PIN has %1 to %2 characters.").arg(kMinCardPin).arg(kMaxCardPin), 2, 0 } };
    }

    // Never drawn: Channel answers or takes note of them.
    static void fill(Prompt &, const proto::StateNote &) { }
    static void fill(Prompt &, const proto::LaunchQuery &) { }

    static QString differ() { return tr("The two entries differ."); }
};

} // namespace

Prompt promptOf(uint32_t id, const proto::Prompt &prompt)
{
    Prompt model;
    model.id = id;
    model.type = proto::typeOf(prompt);
    std::visit([&](const auto &p) { Texts::fill(model, p); }, prompt);
    return model;
}

QString differText()
{
    return Texts::differ();
}

} // namespace bsecret::session
