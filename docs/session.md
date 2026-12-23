# BSecret::Session — B.Secret in a desktop

`libbsecret-session.so`, namespace `bsecret::session`, C++23, Qt Core 6.8 or newer, LGPL-3.0-or-later. It holds
everything about B.Secret's prompts that is not drawing them: a desktop draws a `Prompt`, whichever it is, and sends
back the `Answer` its button gave. A new prompt type in B.Secret then needs a new library, installed with the core that
asks it, and no change or rebuild of the desktop.

| Class | What |
|---|---|
| `Channel` | starts `bsecret-core` with the prompt channel as its fd 3 ([protocols.md](protocols.md) §3), starts it again when it dies, reads its prompts, sends the answers, knows whether the vault is locked, answers the core's question about what the desktop started ([sso.md](sso.md)) |
| `Prompt` | one prompt: title, who asks, text, a secret to write down, up to two fields, the buttons in order, where the focus starts; `press()`, `submit()` and `cancel()` give the answer, or the reason there is none yet |
| `Answer` | what a button said, with the secret typed. Only a `Prompt` makes one; its last copy wipes the secret |
| `Mark` | the session's mark: a shape and a colour |

```cpp
#include <session/Channel.hpp>

auto *channel = new bsecret::session::Channel(QStringLiteral(BSECRET_CORE), environment, this); // BSecret_CORE
connect(channel, &Channel::prompted, view, &View::show);        // draw it
connect(view, &View::answered, channel, &Channel::answer);      // what press(), submit() or cancel() gave
connect(channel, &Channel::withdrawn, view, &View::hide);       // the core died
channel->setLaunchLookup([](quint64 pidfdInode) { return startedFrom(pidfdInode); }); // optional: single sign-on
channel->start();
```

## What the desktop does

- **Draws** the prompt as `Prompt`'s comment says, every text as plain text: programs supply some of it. The mark goes
  on prompts with `marked` set and on no other; a `quoted` text is another program's and is set apart.
- **Keeps the prompt to itself**: above everything, all keys to it, no other program able to read it, draw over it, type
  into it or take a picture of it. This is the trusted path, and the library cannot give it; what a desktop cannot do
  here is what an attacker can.
- **Drops early input**: a key or click within the first half second was meant for something else.
- **Runs in a process no other program of the user can trace.** Whoever holds the channel's socket answers the prompts.

## What the library keeps to

- A prompt starts on a field or on the button that says no; Enter alone never says yes; Escape is always a no.
- An answer goes only to the prompt it was made from, once, and says only what one of that prompt's buttons says:
  "always" is not sent where the core did not offer it.
- The core gets its end of the channel as fd 3, stdin, stdout and stderr, and no other descriptor; of the environment
  only `HOME`, `XDG_RUNTIME_DIR`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, `DBUS_SESSION_BUS_ADDRESS`, `LANG`, `LC_*` and
  `BSECRET_SSH_AGENT`.
- The core is started again one second after it dies, with a new channel, until it has died five times in a row, each
  within 30 s of its start. Exit statuses 0, 1 and 2 are final.
- A message it cannot read is refused, never left without an answer.

The texts are the library's, translatable in the context `BSecretPrompt`.

## Its version

The `SOVERSION` changes when `Prompt`, `Answer`, `Refusal`, `Mark` or `Channel` change for their users. A new prompt type
or another wording does not change it. A desktop that is running keeps the library it loaded: until its next start it
refuses prompt types it does not know, and the operation that asked fails.

`tests/SessionTests.cpp` tests every prompt from the core's message to the answer the core reads, the supervisor with
scripts as the core, and the real core and client end to end. A desktop's own tests can play the core with
`BSecret::Prompt`, the channel's codec, on a `Channel` made from one end of a socketpair.
