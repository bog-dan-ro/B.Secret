# The manager

`bsecret-manager`, shown as **B.Secret** in the applications menu: every program's entries in one window, by group
and by program, with their values on request, and create, edit, move, delete and "ask again" (handoff 10,
approved 2026-12-20). It is a Qt Widgets program and the only part of B.Secret that links Qt; it holds no key and
links no crypto, card or TPM library (a test checks its ELF NEEDED list). Code: `src/manager/`; tests:
`tests/ManagerTests.cpp` (the window against a fake broker, offscreen) and `tests/ManagerCoreTests.cpp` (the core's
side).

Every other client of B.Secret sees only its own entries ([protocols.md](protocols.md) §1). The manager sees all of
them, so whoever could act as the manager would have that power. Same-user malware is the threat (design §2); what
stops it is below.

## Who may be the manager

Four operations (ops 17–20, [protocols.md](protocols.md) §1) reach every owner's entries. The core runs them only
for a peer that passes **the gate**, checked before anything else, so a refused caller does not even make the user
unlock:

1. its executable is the installed manager — the path the core was built with (`BSECRET_MANAGER_PATH`, by default
   `${CMAKE_INSTALL_FULL_BINDIR}/bsecret-manager`);
2. the broker's check is clean, made at every manager request as at every `Get` ([sso.md](sso.md)): nobody traces
   it, every file it has mapped executable is a system file, and Yama is at least 1 — so `LD_PRELOAD`, `LD_AUDIT`,
   a plugin from the home or a debugger fail, and on a machine with Yama 0 nothing passes;
3. B.QS started this very process from the manager's system desktop entry: the core asks B.QS (`Launch`,
   [protocols.md](protocols.md) §3) and requires the answer to be that executable. A script or a terminal running the
   real binary fails here, and so does a process that connects and then executes the manager while a child keeps
   the socket (`identity/Identity.hpp`'s limit): B.QS never recorded it.

Then **the grant**: the manager's first request after an unlock raises B.Secret's `ManagerAccess` prompt, drawn by
B.QS with the session's mark — "B.Secret manager asks to see and change every program's secrets, their values
included, until your secrets are locked again". A yes holds for this manager process (its pidfd inode) until the
vault locks; a no, or any other process, asks again. Failing the gate is audited as `refused reason=manager`, the
answer as `manager decision=granted|denied`.

Lock, Unlock, Status and single sign-on are ordinary operations, which the manager uses like any client.

## What it does

- **Lists** every entry: label, group, the program it belongs to, when it changed, and the "always" mark of single
  sign-on. Values are not listed. The listing comes in replies of up to 64 KiB (about 300 entries each); the manager
  starts again when the vault's epoch moves between replies.
- **Shows or copies a value** only on request (`ManagerGet`), into a masked field or the clipboard. A copied value
  carries the `x-kde-passwordManagerHint: secret` type, which clipboard managers honour by not keeping it, and the
  manager clears the clipboard after 30 seconds if it still holds it. A value that is not text (its content type is
  not `text/…`) is neither shown nor copied.
- **Creates** an entry for any owner: *Personal* — the manager's own owner id, so only the manager reads it — or a
  program (one already in the vault, or an executable picked from the disk). That program then fetches it with the
  usual consent.
- **Edits** an entry in place: label, group, attributes, value, and the owner. A new owner gets the entry encrypted
  again for it (same id, a fresh data key) and loses the old program's "always" mark.
- **Deletes**, **moves to a group** and **asks again** (removes "always") on a selection; each is one commit
  (`ManagerChange`), all entries or none.
- **Groups** are the entries' collections. A new, empty group is kept as a hidden entry of the manager's
  (content type `application/x.bsecret.group`, no value), so it survives a restart and its name stays encrypted;
  renaming or deleting a group acts on its entries and that marker. Moving a program's entry to another group asks
  first: a program that looks its entries up by group (the CLI's `default`) may not find it there; the Secret
  Service shows all of a program's entries whatever their group.
- **Lock** and the **single sign-on** switch; the status bar names the custodies the vault opens with. The window
  empties itself when the vault locks (it asks `Status` every 2 seconds while shown).

Everything the manager shows from the vault is other programs' data and is shown as plain text only.

## The manager process

Before Qt starts, `main()`:

- sets `AT_SPI_BUS_ADDRESS` to a socket that cannot exist (`/dev/null`): any process of the user can switch on the
  accessibility bus, after which a Qt window's text is readable and its buttons pressable over AT-SPI (measured,
  handoff 10 § 7.4; `QAccessible::setActive(false)` does not hold). With the address dead, Qt keeps the window off
  the bus (measured on the real binary). The price: no screen reader in the manager;
- forces the Wayland platform when `WAYLAND_DISPLAY` is set, so XWayland clients can neither drive it with XTest nor
  read its window;
- sets `RLIMIT_CORE` to 0: no core file with the listing in it.

It stays dumpable: a non-dumpable process hides `exe` and `maps` from the broker and could not be identified. Yama
(≥ 1) is what keeps other processes of the user out of its memory.

Values pass through the manager's memory while they are shown, copied or edited (decision A1: typed and shown in
the manager's window). PINs, passphrases and recovery keys never do: they stay on B.Secret's prompt path.

## Audit

`manager-list exe=… entries=N` when a listing starts; a value released to the manager is `get exe=<program> id=…
decision=manager`; changes are `store`, `update`, `delete` and `unmark` lines per entry with `by=manager`. `exe` is
the program the entry belongs to (its path, as in every other line; the manager's own for a Personal entry), so a
program's history reads the same whoever touched its entries ([hardening.md](hardening.md)).

## Build

`-DBSECRET_WITH_MANAGER=ON` (default) needs Qt 6.8 or later (`qt6-base-dev`); `OFF` builds the Qt-free programs only
and makes the core answer no manager. The desktop entry (`share/applications/bsecret-manager.desktop`) has the
absolute `Exec` the core expects. A tree installed under another prefix than it was configured with sets
`-DBSECRET_MANAGER_PATH=` to where the manager really is.

## Limits

- Outside B.QS there is no launch record, so the manager lists nothing (B.Secret itself runs only under B.QS today).
- A machine with Yama 0 lets no manager in (as single sign-on).
- What the manager shows is on the screen: a screenshot the user takes, or someone looking, sees it.
- Vault setup and custodies (stage 2) and the smart card (stage 3) come next; until then, `bsecret enrol`.
