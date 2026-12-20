# askpass and pinentry

Two small programs put other programs' questions on B.Secret's prompt path instead of in a client
window (handoff 05, A):

- **`bsecret-askpass [PROMPT]`**: `SSH_ASKPASS` for `ssh`, `ssh-add`, `ssh-keygen`, `ssh-agent`, and
  `GIT_ASKPASS` for git. The answer is printed with a newline. `SSH_ASKPASS_PROMPT=confirm` asks yes or no
  (exit 0 = yes, nothing printed), `=none` only shows the text; a prompt that starts with "Username" takes a
  visible answer. Exit 1 when cancelled or refused, 2 on a usage error.
- **`pinentry-bsecret`**: a pinentry for gpg-agent (`pinentry-program /usr/bin/pinentry-bsecret` in
  `gpg-agent.conf`). It speaks the part of Assuan that gpg-agent 2.4 uses: `OPTION`, `GETINFO`, `SETDESC`,
  `SETPROMPT`, `SETTITLE`, `SETERROR`, `SETOK`, `SETCANCEL`, `SETREPEAT`, `GETPIN`, `CONFIRM`
  (`--one-button`), `MESSAGE`, `RESET`, `BYE`; `SETKEYINFO`, `SETNOTOK`, `SETREPEAT*`, `SETQUALITYBAR*`,
  `SETGENPIN*`, `SETTIMEOUT` are accepted and not used. A repeated new passphrase is answered with
  `S PIN_REPEATED`, so gpg-agent does not ask a third time.

Both send a native `Ask` ([protocols.md](protocols.md) §1); the core has B.QS draw it (§3) and returns
the answer. **Nothing is stored and nothing is cached**: there is no "remember" choice, and pinentry's
`OPTION allow-external-password-cache` finds nothing to answer from. Code: `src/cli/askpass_main.cpp`,
`src/cli/Pinentry.*`, `src/cli/pinentry_main.cpp`; tests: `tests/AskTests.cpp`, `tests/PinentryTests.cpp`,
`fuzz/FuzzPinentry.cpp`.

## What the prompt shows

Above the program's own text B.QS writes who asks, from the kernel: the **requester** is the program that
started the helper (`/usr/bin/ssh-add`, `/usr/bin/git`, gpg-agent), the **starter** the program that
started the requester (`/usr/bin/bash` for a terminal, or something unexpected such as `/tmp/x` — the
case the header is for). Both are read race-free through pidfds when the helper connects
([protocols.md](protocols.md) §2).

- A **non-dumpable** requester or starter hides its executable from every other process of the user:
  `ssh-agent` and `gpg-agent` do. The prompt then says the program could not be identified and adds the
  name the process gives itself, marked as such.
- gpg-agent reports the client it serves (`OPTION owner=PID/UID HOST`); the prompt shows it as the
  requester's own statement.
- All text inside the quotation is the program's and untrusted, buttons included. B.Secret's own prompts
  carry the session's secret mark; `Ask` prompts never do, so a program cannot dress its question up as
  B.Secret's.

## Limits

- A program that is the requester itself (or the terminal it runs in, or one it was started by with
  `LD_PRELOAD`) is shown as itself: the user sees an attacker only where the attacker starts the helper or
  the requester (design §2, Class B).
- Asks are serialised with B.Secret's own prompts by the core; a program can still ask often.
- B.Secret must be running in the session (it is started by B.QS): elsewhere both helpers fail at once
  (askpass exits 1, pinentry answers `ERR 83886081 General error`).
