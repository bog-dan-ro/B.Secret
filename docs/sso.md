# Single sign-on

Once the vault is unlocked, a program that B.QS started from the applications menu can get its own
secrets without a consent prompt — only the secrets the user allowed it "always", only while single
sign-on is on, and only if nothing has tampered with the program (handoff 05, A3: SSO1–SSO5 and S1–S7,
approved 2026-12-19). Everything else keeps the consent prompt. SSH signatures are never single sign-on:
they keep "allow until locked" ([ssh-agent.md](ssh-agent.md)).

Why so narrow: programs such as `secret-tool lookup`, `bsecret get` or `git credential fill` print the secret
they are given, so any program could run them and read the output. A check of the requester cannot tell
a mail client, which uses its password itself, from such a deputy. So the user marks the secrets, and only
programs B.QS itself started from a system entry qualify — not one started from a terminal, whose shell runs
the user's rc files and whose terminal takes commands over D-Bus.

## The switch

Off by default. `bsecret sso on` turns it on after a confirmation prompt that B.QS draws with the session's
mark; `bsecret sso off` turns it off with none. It is bit 0 of the vault header's flags
([vault-format.md](vault-format.md)), under the FileMAC: only the core, holding the master key, can change it.
`bsecret status` shows it. Turning it off keeps the marks: on again, they count again.

## The mark

A secret's entry carries a policy bit, "always for this program". The consent prompt offers a fourth answer,
**Always for this program**, only when single sign-on is on and this very request passes every check below —
so the choice means "silently next time, when started this way". It releases the secret and sets the bit.
`Store` with replace keeps the mark of the entry it replaces (libsecret saves a changed password that way);
`Update` keeps it. The manager takes a mark away ("Ask again", [manager.md](manager.md)); a new owner given to an entry
there clears it too.

## When a release is silent

All of these, at each `Get` (native) or `GetSecret(s)` (Secret Service):

1. Single sign-on is on and the entry is marked.
2. **The broker's check** (`src/identity/Clean.*`), through `/proc/<pid>` confirmed against the client's pidfd:
   - `TracerPid` is 0;
   - every file-backed executable mapping in `maps` — the executable is one — is a system file: the path
     still names the mapped file (its device and inode), it is root's, and neither it nor any directory above
     it can be changed by the user: not writable (`faccessat(W_OK, AT_EACCESS)`: groups, ACLs and read-only
     mounts included) and, for a directory, not the user's own. Deleted files and `memfd` code fail. This
     catches `LD_PRELOAD` and `LD_AUDIT` libraries, plugins and PKCS#11 providers loaded from the home;
   - Yama's `ptrace_scope` is at least 1, so that only the program's ancestors (B.QS) may attach after the
     check. Without Yama, or with 0, nothing is clean.

   Anonymous executable memory is not judged: on sparc64 every process has some (the PLT puts every data
   segment's bss in writable and executable memory, and so is the heap), and it holds no file to judge.
   The result travels to the core with the identity (`sso` in the `Forward`, [protocols.md](protocols.md) §2).
3. **B.QS's launch record.** B.QS records each program it starts from a desktop entry under
   `/usr/share/applications` with no file or URL arguments and not in a terminal: the pidfd inode of the
   process it started, which no other process ever has on 64-bit, and the program it exec'd — resolved on
   PATH by B.QS itself, as a canonical path. The record ends when the process does. The core asks for it over
   the prompt channel (`Launch`, §3) and requires it to be **the requester's executable**: a wrapper script or
   an interpreter runs another executable than the one B.QS started, and does not qualify.

Any failed condition falls back to the consent prompt. The audit log says why: `get … decision=sso` for a
silent release, `decision=always` when the user chose it, and on a marked entry that fell back
`sso=mapping|traced|yama|unreadable|not-checked` (the broker's check) or `sso=launch` (no matching record).
`sso exe=… state=on|off` records the switch.

Single sign-on never unlocks: a locked vault still asks for the card first.

## Limits

- A program that loads code from a place the user can write *after* the check (a plugin, a script, an
  extension in its profile) holds the secret by then — design §2, Class B.
- The check sees files, not interpreted code. An interpreter started directly by a system entry
  (`Exec=python3 app.py`) passes, and runs whatever its user site-packages or `usercustomize.py` contain; all
  its scripts also share one owner (`exe:/usr/bin/python3.X`). Script entries (`#!`) and wrappers do not
  qualify, since their executable differs from the program B.QS started.
- The session environment comes from the login (`~/.profile`, `environment.d`). What it makes a program load
  as a library is caught while mapped; what it makes an embedded interpreter run is not.
- Under Yama 1 a program may itself allow any process to trace it (`PR_SET_PTRACER_ANY`), which nothing
  outside can see.
- The user's processes can restore an older vault file (the accepted rollback gap, decision 4), with the
  switch or a mark as they were.
- The broker reads `exe` and `maps` of a client only if the client's capabilities are a subset of its own:
  in a seat session every process has the ambient `CAP_WAKE_ALARM` (`pam_systemd`), so do B.QS's children and
  the broker; a client with more (file capabilities) cannot be identified at all.
