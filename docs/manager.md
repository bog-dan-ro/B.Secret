# The manager

`bsecret-manager`, shown as **B.Secret** in the applications menu: every program's entries in one window, by group
and by program, with their values on request, and create, edit, move, delete and "ask again"; the vault's setup and
its custodies (handoff 10, approved 2026-12-20). It is a Qt Widgets program and the only part of B.Secret that links Qt; it holds no key and
links no crypto, card or TPM library (a test checks its ELF NEEDED list). Code: `src/manager/`; tests:
`tests/ManagerTests.cpp` (the window against a fake broker, offscreen), `tests/ManagerCoreTests.cpp` and
`tests/CustodyCoreTests.cpp` (the core's side).

Every other client of B.Secret sees only its own entries ([protocols.md](protocols.md) §1). The manager sees all of
them, so whoever could act as the manager would have that power. Same-user malware is the threat (design §2); what
stops it is below.

## Who may be the manager

Four operations (ops 17–20, [protocols.md](protocols.md) §1) reach every owner's entries, and a fifth (21
`CustodySet`) changes what opens the vault. The core runs them only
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

`CardInfo` (op 22) passes the gate only: it reads public key metadata from the card and is needed before any vault
exists, so there is nothing to unlock and no grant to ask for.

Lock, Unlock, Status, Enrol and single sign-on are ordinary operations, which the manager uses like any client.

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

## Setting up

With no vault, the window shows the setup page instead of the entries. It offers, in the order B.Secret will try
them:

- each retired card slot (82–95) that holds a P-384 key, with a label to type — the manager asks `CardInfo`, which
  reads GET METADATA of each slot (no PIN, no try spent); a slot with another key is listed as not usable, and
  without a card the page says so and offers to look again;
- this computer's TPM, when `Status` says the core has one (the core makes a TPM custody only where `/dev/tpmrm0` or
  `/dev/tpm0` exists);
- a passphrase;
- a recovery key.

The first P-384 card key and the recovery key are chosen to begin with (enrolment decision E6). **Create vault**
sends the ordinary `Enrol` with that list: B.QS confirms it, asks for the TPM PIN or the passphrase and shows the
recovery key in B.Secret's own prompts, and the window then opens the new vault (B.QS asks for the manager's access
once). Generating a key on the card is stage 3; until then a slot needs a key made with `yubico-piv-tool`.

## Custodies

**Custodies** in the toolbar opens the list of what opens the vault, in the order B.Secret tries it, with Add (a free
card slot holding a P-384 key, the TPM, a passphrase, a recovery key — one of each but the cards), Remove, Change (a
new TPM PIN, passphrase or recovery key), Move up and Move down. Nothing is sent until **Apply**; then the whole list
goes to the core as one `CustodySet`, each item "keep custody #i" or "new: type, slot, label". The dialog says
beforehand what the change will ask for. The last custody cannot be removed.

What the core does with it ([protocols.md](protocols.md) §1, [vault-format.md](vault-format.md)):

- it always asks first in B.QS's **ConfirmCustody** prompt, which lists the custodies after the change, the removed
  ones, and whether a new master key follows (decision D1: the manager's grant does not cover custodies);
- **additions and a new order** keep the master key: the new custodies are made as at enrolment (a card's public key
  read without a PIN, a TPM PIN or passphrase typed in B.QS, a new recovery key shown once);
- **a removal or a change makes a new master key** (decision 5): every entry's data key is wrapped again; a kept card
  needs nothing (its public point is in the vault); a TPM PIN and a passphrase are typed again in B.QS (the same or a
  new one — a TPM gets a new sealed object); and if the vault had a recovery key, B.QS's **RecoveryChoice** prompt
  offers to keep it by typing it (checked against the vault's recovery recipient; wrong asks again) or to get a new
  one, shown once (Bogdan's review of § 9). A copy of the old vault file still opens with the removed secret — to the
  old master and the entries as they were — never the new one;
- a cancel at any step writes nothing; the change is one write.

PINs, passphrases and recovery keys pass only through B.QS's prompts to the core, never through the manager.

While the vault is open through the card (the lock on card removal, [protocols.md](protocols.md) §1), removing the
card's custody does not end the watch: the vault was opened with that card and the core still holds its PIN for the
SSH agent, so taking the card out still locks the vault and drops the PIN, until the next lock.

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
decision=manager`; changes are `store`, `update`, `delete` and `unmark` lines per entry with `by=manager`. A custody
change is one `custody` line: the types after it, the types removed, whether the master changed, how the recovery key
went through it (`retyped`, `new`), and the result; never a label. Setting up is the ordinary `enrol` line. `exe` is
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
- The smart card's own management — PIN and PUK, key generation — is stage 3. The setup page needs a P-384 key already
  in a retired slot.
