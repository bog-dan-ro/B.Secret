// SPDX-License-Identifier: LGPL-3.0-or-later
#pragma once

#include "session/Export.hpp"
#include "session/Prompt.hpp"

#include <QObject>
#include <QProcessEnvironment>

#include <chrono>
#include <functional>
#include <memory>

namespace bsecret::session {

/*!
 * The desktop's end of B.Secret's prompt channel (docs/protocols.md §3, docs/session.md), and the bsecret-core on its
 * other end.
 *
 * start() runs the core with one end of a socketpair as its fd 3 and keeps the other: that socket is the trusted path.
 * Only its holder can answer the core's prompts — a PIN, a passphrase, a consent. The core gets fd 3 and stdin, stdout
 * and stderr, no other descriptor of this process, and only the environment variables it accepts.
 *
 * One prompt at a time: the core waits for each answer. A core that dies is started again with a new channel; a prompt
 * it left open is withdrawn. It is not started again when it ended on purpose (exit status 0: the channel was closed;
 * 1: another core holds the vault, or it cannot be opened; 2: no fd 3), when it cannot be started at all, or when it
 * keeps dying at once.
 */
class BSECRET_SESSION_EXPORT Channel final : public QObject
{
    Q_OBJECT

public:
    struct Restarts
    {
        int maxQuickDeaths = 5; // in a row, each within quick of its start: give up
        std::chrono::milliseconds quick{ 30'000 };
        std::chrono::milliseconds delay{ 1'000 };
    };

    //! \a core is the bsecret-core program (the CMake package's BSecret_CORE), \a session the environment of the
    //! session's programs.
    Channel(const QString &core, const QProcessEnvironment &session, QObject *parent = nullptr);
    //! On an already connected socket and no process, for tests.
    explicit Channel(int socket, QObject *parent = nullptr);
    ~Channel() override;

    void setRestarts(const Restarts &restarts);
    /*!
     * The desktop's launch records (docs/sso.md): the program it started, as a canonical path, for the process whose
     * pidfd has this inode, if it came from a system desktop entry; else empty. The core's question is answered with it
     * at once, without a prompt. Without a lookup the answer is always "none".
     */
    void setLaunchLookup(std::function<QString(quint64 inode)> lookup);

    void start();
    bool isLocked() const;
    //! Answers the open prompt; ignored when \a answer is not to that one.
    void answer(const bsecret::session::Answer &answer);

Q_SIGNALS:
    void prompted(const bsecret::session::Prompt &prompt);
    //! The core went away with a prompt open: hide it, its answer has nowhere to go.
    void withdrawn();
    void lockedChanged(bool locked);

private:
    struct Q_DECL_HIDDEN Private;
    std::unique_ptr<Private> d;
};

} // namespace bsecret::session
