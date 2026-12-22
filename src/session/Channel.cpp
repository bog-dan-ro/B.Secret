// SPDX-License-Identifier: LGPL-3.0-or-later
#include "session/Channel.hpp"

#include "proto/Prompt.hpp"
#include "session/Texts.hpp"

#include <QDebug>
#include <QElapsedTimer>
#include <QProcess>
#include <QScopeGuard>
#include <QSocketNotifier>
#include <QTimer>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

namespace bsecret::session {

namespace {

QProcessEnvironment coreEnvironment(const QProcessEnvironment &session)
{
    static const QStringList kKeep = {
        QStringLiteral("HOME"),
        QStringLiteral("XDG_RUNTIME_DIR"),
        QStringLiteral("XDG_DATA_HOME"),
        QStringLiteral("XDG_STATE_HOME"),
        QStringLiteral("DBUS_SESSION_BUS_ADDRESS"),
        QStringLiteral("LANG"),
        QStringLiteral("BSECRET_SSH_AGENT") // the session's SSH agent setting, passed on to the broker
    };
    QProcessEnvironment core;
    for (const QString &name : session.keys()) {
        if (kKeep.contains(name) || name.startsWith(QLatin1String("LC_")))
            core.insert(name, session.value(name));
    }
    return core;
}

} // namespace

struct Channel::Private
{
    explicit Private(Channel *channel) : q(channel) { }

    void launch();
    void ended(int exitCode, QProcess::ExitStatus status);
    void attach(int fd);
    void detach();
    void read();
    void refuse(ByteView message, Error error);
    void send(ByteView message);

    Channel *q;
    QProcess *core = nullptr;
    QTimer restart;
    Restarts restarts;
    QElapsedTimer started;
    int quickDeaths = 0;
    int socket = -1;
    std::unique_ptr<QSocketNotifier> notifier;
    std::optional<Prompt> open; // awaiting its answer
    bool locked = true;
    std::function<QString(quint64)> launchLookup;
};

Channel::Channel(const QString &core, const QProcessEnvironment &session, QObject *parent)
    : QObject(parent), d(std::make_unique<Private>(this))
{
    d->core = new QProcess(this);
    d->core->setProgram(core);
    d->core->setProcessEnvironment(coreEnvironment(session));
    d->core->setProcessChannelMode(QProcess::ForwardedChannels);
    // Applied after the child process modifier: every descriptor from 4 up is closed.
    QProcess::UnixProcessParameters parameters;
    parameters.flags = QProcess::UnixProcessFlag::CloseFileDescriptors | QProcess::UnixProcessFlag::ResetSignalHandlers;
    parameters.lowestFileDescriptorToClose = 4;
    d->core->setUnixProcessParameters(parameters);
    connect(d->core, &QProcess::finished, this,
            [this](int exitCode, QProcess::ExitStatus status) { d->ended(exitCode, status); });
    connect(d->core, &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
        if (error != QProcess::FailedToStart)
            return; // a crash comes through finished()
        qWarning().noquote() << "B.Secret: cannot start" << d->core->program() << "-" << d->core->errorString();
        d->detach();
    });
    d->restart.setSingleShot(true);
    connect(&d->restart, &QTimer::timeout, this, [this] { d->launch(); });
}

Channel::Channel(int socket, QObject *parent) : QObject(parent), d(std::make_unique<Private>(this))
{
    d->attach(socket);
}

Channel::~Channel()
{
    blockSignals(true); // who listens may be going too
    d->detach(); // the core sees its channel close and ends
    if (!d->core || d->core->state() == QProcess::NotRunning)
        return;
    d->core->disconnect(this);
    d->core->terminate();
    if (!d->core->waitForFinished(1000)) {
        d->core->kill();
        d->core->waitForFinished(1000);
    }
}

void Channel::setRestarts(const Restarts &restarts)
{
    d->restarts = restarts;
}

void Channel::setLaunchLookup(std::function<QString(quint64)> lookup)
{
    d->launchLookup = std::move(lookup);
}

bool Channel::isLocked() const
{
    return d->locked;
}

void Channel::start()
{
    if (!d->core || d->core->state() != QProcess::NotRunning)
        return;
    d->restart.stop();
    d->quickDeaths = 0;
    d->launch();
}

void Channel::Private::launch()
{
    detach();
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair) != 0) {
        qWarning() << "B.Secret: cannot create the prompt channel:" << strerror(errno);
        return;
    }
    const int child = pair[1];
    // In the child, before exec: its end becomes fd 3 (dup2 clears close-on-exec).
    core->setChildProcessModifier([child] {
        if (child == 3)
            fcntl(3, F_SETFD, 0);
        else
            dup2(child, 3);
    });
    attach(pair[0]);
    started.start();
    core->start(); // forks before it returns, so this process's copy of the core's end can go
    ::close(child);
    qInfo().noquote() << "B.Secret: starting" << core->program();
}

void Channel::Private::ended(int exitCode, QProcess::ExitStatus status)
{
    detach();
    const QString &program = core->program();
    if (status == QProcess::NormalExit && exitCode >= 0 && exitCode <= 2) {
        qInfo().noquote() << "B.Secret:" << program << "ended with status" << exitCode << "- not starting it again";
        return;
    }
    quickDeaths = started.durationElapsed() < restarts.quick ? quickDeaths + 1 : 1;
    if (quickDeaths >= restarts.maxQuickDeaths) {
        qWarning().noquote() << "B.Secret:" << program << "keeps dying at start; giving up";
        return;
    }
    qWarning().noquote() << "B.Secret:" << program
                         << (status == QProcess::CrashExit ? QStringLiteral("crashed")
                                                           : QStringLiteral("exited with status %1").arg(exitCode))
                         << "- restarting";
    restart.start(restarts.delay);
}

void Channel::Private::attach(int fd)
{
    socket = fd;
    notifier = std::make_unique<QSocketNotifier>(fd, QSocketNotifier::Read);
    connect(notifier.get(), &QSocketNotifier::activated, q, [this] { read(); });
}

void Channel::Private::detach()
{
    if (socket < 0)
        return;
    notifier.reset();
    ::close(std::exchange(socket, -1));
    if (std::exchange(open, std::nullopt))
        emit q->withdrawn();
    if (!std::exchange(locked, true))
        emit q->lockedChanged(true);
}

void Channel::Private::read()
{
    std::vector<uint8_t> buffer(proto::kMaxMessage);
    const auto wiped = qScopeGuard([&] { wipe(buffer); }); // a ShowSecret carries the recovery key
    iovec iov{ buffer.data(), buffer.size() };
    msghdr message{};
    message.msg_iov = &iov;
    message.msg_iovlen = 1;
    const ssize_t n = recvmsg(socket, &message, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    if (n < 0 && (errno == EAGAIN || errno == EINTR))
        return;
    if (n <= 0)
        return detach(); // the core is gone; its end decides about a restart
    const ByteView received(buffer.data(), size_t(n));
    if (message.msg_flags & MSG_TRUNC)
        return refuse(received, { Errc::TooLarge });
    const auto decoded = proto::decodePrompt(received);
    if (!decoded)
        return refuse(received, decoded.error());

    if (const auto *note = std::get_if<proto::StateNote>(&decoded->prompt)) {
        if (std::exchange(locked, note->locked) != note->locked)
            emit q->lockedChanged(note->locked);
        return;
    }
    const uint32_t id = decoded->header.id;
    if (const auto *query = std::get_if<proto::LaunchQuery>(&decoded->prompt)) {
        const QByteArray program = launchLookup ? launchLookup(query->inode).toUtf8() : QByteArray();
        std::vector<uint8_t> out(proto::kMaxMessage);
        auto encoded = proto::encodeAnswer(out, proto::kLaunchQuery, id,
                                           proto::LaunchAnswer{ { program.constData(), size_t(program.size()) } });
        if (!encoded) // a path over the protocol's limit: not one of ours
            encoded = proto::encodeAnswer(out, proto::kLaunchQuery, id, proto::LaunchAnswer{});
        if (encoded)
            send(*encoded);
        return;
    }
    const Prompt prompt = promptOf(id, decoded->prompt);
    open = prompt;
    emit q->prompted(prompt);
}

// A message this library cannot show, from a newer core for instance: said so, or the core would wait for ever.
void Channel::Private::refuse(ByteView message, Error error)
{
    qWarning() << "B.Secret: cannot read a message from bsecret-core:" << errorText(error.code);
    Reader in(message);
    const auto header = proto::wire::readHeader(in);
    if (!header)
        return;
    std::vector<uint8_t> out(proto::kMaxMessage);
    if (const auto encoded = proto::encodeAnswerError(out, header->type, header->id, error))
        send(*encoded);
}

void Channel::answer(const Answer &answer)
{
    if (!d->open || d->open->id != answer.m_id)
        return;
    const Prompt prompt = *std::exchange(d->open, std::nullopt);
    const bool offered = std::ranges::any_of(
            prompt.buttons, [&](const Prompt::Button &button) { return button.consent == answer.m_consent; });
    const auto consent = offered ? proto::Consent(answer.m_consent) : proto::Consent::Deny;
    const auto encode = [&](std::span<uint8_t> out, proto::Consent c, ByteView secret) {
        if (prompt.type == proto::kSshSignPrompt)
            return proto::encodeAnswer(out, prompt.type, prompt.id, proto::SshAnswer{ c, secret });
        if (proto::takesSecret(prompt.type))
            return proto::encodeAnswer(out, prompt.type, prompt.id,
                                       proto::UnlockAnswer{ c == proto::Consent::Deny, secret });
        return proto::encodeAnswer(out, prompt.type, prompt.id, c);
    };
    std::vector<uint8_t> buffer(proto::kMaxMessage);
    const ByteView secret(reinterpret_cast<const uint8_t *>(answer.m_secret.constData()),
                          size_t(answer.m_secret.size()));
    auto encoded = encode(buffer, consent, secret);
    if (!encoded) // a secret longer than the protocol takes: a no
        encoded = encode(buffer, proto::Consent::Deny, {});
    if (encoded)
        d->send(*encoded);
    wipe(buffer);
}

void Channel::Private::send(ByteView message)
{
    if (socket >= 0
        && ::send(socket, message.data(), message.size(), MSG_NOSIGNAL | MSG_DONTWAIT) != ssize_t(message.size()))
        qWarning() << "B.Secret: cannot answer bsecret-core:" << strerror(errno);
}

} // namespace bsecret::session
