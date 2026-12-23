# Protocols v1

Three channels, one framing. Code: `src/proto/` (`Wire`, `Native`, `CoreChannel`, `Prompt`); every
decoder is a fuzz target (`fuzz/run.sh BUILD proto`).

```
client ──native socket──► bsecretd ──socketpair (bsecretd fd 3)──► bsecret-core ◄──socketpair (core fd 3)── B.QS
          §1 native API                §2 broker <-> core                             §3 prompt channel
```

## Framing (all channels)

- AF_UNIX **`SOCK_SEQPACKET`**: one message per packet. A packet larger than the channel's limit, or
  received with `MSG_TRUNC`, closes the connection.
- Limit **64 KiB per message** (`kMaxMessage`); a broker→core `Forward` may add 16 KiB for the peer.
- All integers **little-endian**, as in the vault.
- Header, 8 bytes: `type u16 | flags u16 | id u32`. `flags` must be 0. The requester chooses `id`; the
  reply echoes it. A reply's type is the request's type `| 0x8000`.
- Reply body: `status u8 | detail i32`, then the reply's fields only if `status` is 0. A non-zero status
  is an `Errc` value (`src/base/Error.hpp`, numbers fixed: 1 System, 2 ArenaFull, 3 Malformed,
  4 Unsupported, 5 TooLarge, 6 AuthFailed, 7 NotFound, 8 Busy, 9 Transport, 10 CardStatus,
  11 PinRefused, 12 PinBlocked, 13 Policy, 14 Tpm); readers refuse unknown values and a detail with
  status 0.
- Fields: `str8` = `u8` length ‖ UTF-8; `str16` = `u16` length ‖ UTF-8; `attributes` = `u16` count ×
  (name `str8`, value `str16`); `id` = 16 bytes; `blob32` = `u32` length ‖ bytes; times `u64` seconds.
- A message must use its packet exactly: nothing may follow the last field. The encodings are
  canonical (one byte string per message), which the fuzzer checks by re-encoding.

## 1. Native API — client ↔ `bsecretd`

Socket `$XDG_RUNTIME_DIR/bsecret/socket` (directory 0700). The client never names an owner: the broker
derives it from the connection (`SO_PEERPIDFD`, `src/identity`), and every operation acts on the
caller's own entries only.

| Type | Request body | Reply fields |
|---|---|---|
| 1 Status | — | `locked u8` (0/1), custodies in the order the core tries them: `u8` count × (recipient type `u16`, slot `u8` (a card's; 0 for the others), label `str8` (a card's; empty for the others)), `sso u8` (0/1: single sign-on on; while locked as the header says, not yet authenticated), `tpm u8` (0/1: this machine has a TPM the core can make a custody with) |
| 2 Store | `replace u8` (0/1), collection `str8`, label `str16`, `attributes`, content type `str8`, value `blob32` (≤ 60 KiB) | `id` |
| 3 Search | collection `str8` (empty = all), `attributes` (all must match) | `u16` count × item: `id`, collection `str8`, label `str16`, `attributes`, content type `str8`, created `u64`, modified `u64` |
| 4 Get | `id` | value `blob32` (≤ 60 KiB) |
| 5 Delete | `id` | — |
| 6 Hmac | `id`, data `blob32` (≤ 60 KiB) | 32 bytes: HMAC-SHA256(key = the secret's value, data) |
| 7 Derive | `id`, info (`u16` length ‖ bytes), length `u8` (1…64) | key: `u8` length (1…64) ‖ HKDF-SHA256(IKM = the value, empty salt, info) |
| 8 Lock | — | — |
| 9 Enrol | `u8` count (1…16) × wanted recipient: type `u16` (2 PIV card slot, P-384; 3 TPM; 4 passphrase; 5 recovery key), then for PIV only: slot `u8` (0x82…0x95), label `str8` (≤ 64) | — |
| 10 Item | `id` | one item, encoded as in `Search` |
| 11 Update | `id`, `mask u8` (1 label, 2 attributes, 4 value; at least one, no other bit), then only the fields the mask names, in this order: label `str16`, `attributes`, content type `str8` + value `blob32` (≤ 60 KiB) | — |
| 12 Unlock | — | — |
| 13 Ask | kind `u8` (1 secret, 2 new secret, 3 visible text, 4 confirm, 5 message), title `str8`, description `str16` (≤ 4096), prompt `str8`, ok label `str8`, cancel label `str8`, reported `str8` | `u8` 1 = yes / ok, 0 = cancelled or no; answer `u8` length (0…255) ‖ bytes (empty with a 0, and for confirm and message) |
| 14 SshIdentities | — | `u8` count (≤ 8) × (key blob `u16` length ‖ bytes (≤ 2048), comment `str8`) |
| 15 SshSign | key blob, data (≤ 8192), flags `u32`, host key (all blobs `u16` length ‖ bytes, ≤ 2048), session id `u8` length ‖ bytes (≤ 64), bind signature blob, destination `str8`, `u8` count (≤ 8) × known_hosts field `str16` (≤ 1024) | the SSH signature blob, `u16` length ‖ bytes (≤ 2048) |
| 16 Sso | `on u8` (0/1) | — |
| 17 ManagerList | `from u32` (a position in the vault's index) | `epoch u64`, `total u32`, `next u32` (≤ total; total at the end), `u16` count × entry: owner `str8` (1…255), `id`, collection `str8`, label `str16`, `attributes`, content type `str8`, created `u64`, modified `u64`, policy `u32` — as many as fit 64 KiB |
| 18 ManagerGet | `id` | value `blob32` (≤ 60 KiB), as `Get` |
| 19 ManagerPut | `id` (all zero: a new entry), `mask u8` (1 owner, 2 collection, 4 label, 8 attributes, 16 value; a new entry all five, a change at least one, no other bit), then only the fields the mask names, in this order: owner `str8` (1…255), collection `str8`, label `str16`, `attributes`, content type `str8` + value `blob32` (≤ 60 KiB) | `id`, as `Store` |
| 20 ManagerChange | action `u8` (1 delete, 2 un-mark "always", 3 move to a collection), collection `str8` (only for 3), `u16` count (1…1024) × `id` | `u16` entries changed |
| 21 CustodySet | `u8` count (1…16) × item: type `u16` — 0: keep the vault's recipient at `index u8` (0…15); 2, 3, 4, 5: a new custody as in `Enrol` (for a card: slot `u8`, label `str8` ≤ 64) | — |
| 22 CardInfo | — | `reader u8` (0/1: a card reader is there), `present u8` (0/1: a PIV card answered; only with a reader), PIN tries `i16`, PUK tries `i16` (−1: the card does not say), management key algorithm `u8` (0x03 3DES, 0x08/0x0A/0x0C AES-128/192/256; 0 unknown), default `u8` (0 changed, 1 the factory key, 2 the card does not say), `u8` count (≤ 24; 0 unless present) × (slot `u8` (9A, 9C, 9D, 9E, 0x82…0x95, each once), algorithm `u8` as GET METADATA reports it (0: empty; 0x14 P-384), used by `u8` (bit 0 a custody of the vault, bit 1 the SSH agent)) — every slot the card has |
| 23 CardPin | action `u8` (1 change the PIN, 2 change the PUK, 3 unblock the PIN with the PUK) | — |
| 24 CardGenerate | slot `u8` (any; the core takes only an empty retired one no custody uses) | the new key's public point, 97 bytes (04 ‖ x ‖ y) |

- A reply that would exceed 64 KiB (a `Search` matching many entries) fails with `TooLarge`; search
  narrower.
- `Store` with `replace` = 1 overwrites the caller's entry with the same collection and attributes;
  with 0 it always adds an entry.
- `Get` is a raw release: the core asks for consent, unless single sign-on releases it ([sso.md](sso.md)).
  `Hmac` and `Derive` are Tier 0: the value never leaves the core.
- `Enrol` creates the vault, only when there is none (`Policy` otherwise), with the recipients in the
  order given (the order the core later tries them in). A duplicate custody or slot is `Malformed`; a
  custody this machine lacks (no card reader, no TPM) `Unsupported`, and so is a card slot that does
not hold a P-384 key (detail: the slot's algorithm byte, e.g. 0x11 for P-256). B.QS confirms the set, takes a
  new TPM PIN or passphrase, and shows the generated recovery key (§3); a no or a cancel at any step
  answers `Policy` and writes nothing. Afterwards the vault is unlocked. The passphrase recipient
  gets the format's default Argon2id cost (ops 3, 256 MiB).
- `Item` and `Update` act on the caller's own entry only (`NotFound` otherwise). `Update` keeps the id and
  the creation time, sets the modification time, and writes a new value under a fresh data key; it asks
  no consent (the caller writes its own entry, as with `Store`). The three ops were added for the Secret
  Service shim ([secret-service.md](secret-service.md)).
- A request that needs the master while the vault is locked waits for the unlock prompt; a cancelled
  prompt answers `Policy`. `Unlock` does only that. `Lock` wipes the master. The core also locks by itself
  when the vault was opened with the card and that card leaves its reader: it asks pcscd for the reader's state
  (no card session) before each request and every second while idle, and locks when the card is absent, when
  the reader's count of card events has changed since the unlock (taken out and put back), or when it cannot
  tell. A vault opened with a passphrase, the TPM or the recovery key is not watched.
- `Ask` is another program's question, sent by `bsecret-askpass` or `pinentry-bsecret`
  ([askpass-pinentry.md](askpass-pinentry.md)): B.QS draws it with the program that started the caller (and
  who started that one) above the text, and the answer goes back; nothing is stored. It needs no vault and
  no unlock. All its text is the program's, untrusted; `reported` is what the requester says about its own
  client (gpg-agent's `owner`), shown as such.
- `SshIdentities` and `SshSign` are B.Secret's SSH agent ([ssh-agent.md](ssh-agent.md)): the broker makes
  them from its agent socket, with the session-bind it keeps per connection, known_hosts' name for the
  destination on ssh's command line and the host-name fields of the known_hosts lines that carry the bound
  host key. The broker refuses both from a native client (`Policy`): their fields are its word. Neither
  needs a vault.
- An entry's metadata — collection, label, attributes and content type as the wire encodes them — is at most
  60 KiB (`Store`, `Update`, `ManagerPut` answer `Malformed` above), so that every entry fits a `ManagerList` reply
  with its owner.
- `ManagerList`, `ManagerGet`, `ManagerPut` and `ManagerChange` are the manager's ([manager.md](manager.md)): they
  act on every owner's entries. The core runs them only for the installed `bsecret-manager`, clean, that B.QS started
  from its entry — anyone else gets `Policy` before any unlock prompt — and only after B.QS's `ManagerAccess` prompt,
  once per manager process until the vault locks. `ManagerPut` with a new owner encrypts the entry again for it (same
  id) and clears the "always" mark; `owner` must be `exe:` and an absolute path. `ManagerChange` changes all its
  entries or none (an unknown id: `NotFound`; a repeated one: `Malformed`), in one write. None of them prompts for
  consent: the grant is the consent.
- `CustodySet` and `CardInfo` are the manager's too ([manager.md](manager.md), "Custodies"). `CustodySet` passes the
  gate and the grant as ops 17–20, and is then always confirmed in B.QS's `ConfirmCustody` prompt, grant or not. Its
  list is the vault's custodies as wanted, in order: a recipient not kept is removed. Additions and a new order wrap the
  current master for the new recipients; a removal (and a change, which is a removal and a new one) makes a new master
  ([vault-format.md](vault-format.md), "Removing a recipient"): a kept card is wrapped again from its public point,
  every other custody — kept or new — is made again in B.QS's prompts (`NewSecret` for a TPM PIN or a passphrase; for a
  recovery key `RecoveryChoice` when the vault had one, else a new key and `ShowSecret`). The rules of `Enrol` hold for
  the result (one TPM, one passphrase, one recovery key, each slot once and retired: `Malformed`; a new card without a
  reader, a TPM to make without one: `Unsupported`), checked before any prompt. A no or a cancel at any step answers
  `Policy` and writes nothing; the change is one write. The same list as the vault's asks nothing and writes nothing.
  `CardInfo` reads the card without a PIN (no try spent) and needs no vault, so it passes the gate only, not the unlock
  or the grant; no reader answers `reader` 0, no card or a card that is not PIV `present` 0. The tries come from
  empty VERIFYs (63Cx) — the PUK's from GET METADATA 81 where its tag 06 holds the count left (YubiKey), else from
  an empty VERIFY of the PUK (PivApplet 0.9.0, whose tag 06 is the total). A slot the card does not have (6A86) is
  not listed. Used by: the vault's card custodies (while locked, as the file's plaintext says), and 9A for the SSH
  agent while it is on and 9A holds a P-384 key.
- `CardPin` and `CardGenerate` are the manager's card operations ([manager.md](manager.md), "The smart card"), behind
  the gate only like `CardInfo` (the setup generates a key before a vault exists); B.QS's `CardSecret` prompts, in which
  the values are typed, are their confirmation. `CardPin` asks for the current PIN (or the PUK, with its tries), then
  the new PIN (or PUK), and only then uses the card: the tries must still be those shown (else `Policy`), one CHANGE
  REFERENCE DATA or RESET RETRY COUNTER, never retried, then a card reset. A wrong value is `PinRefused` with the tries
  left as detail, a blocked counter `PinBlocked` (before any prompt when it is already). `CardGenerate` refuses with
  `Policy`, before any prompt, a slot that is not retired (9A, 9C, 9D, 9E…), one a custody of the vault uses, and one
  that holds a key; then B.QS asks for the management key (hexadecimal digits: 48 for 3DES, 32/48/64 for AES), a wrong
  one is `AuthFailed`, an ill-typed one `Malformed`. A cancel is `Policy`; nothing has reached the card.
- `Sso` turns single sign-on on (after B.QS's `ConfirmSso` prompt; a no answers `Policy`) or off (no prompt)
  ([sso.md](sso.md)). It writes the vault, so a locked vault is unlocked first.

## 2. Broker ↔ core — the socketpair on `bsecretd`'s fd 3

| Type | Direction | Header `id` | Body |
|---|---|---|---|
| `0x0100` Forward | broker → core | connection number | owner (`u8` length 1…255 ‖ bytes), exe `str16` (1…4096 bytes), pid `u32`, uid `u32`, cgroup id `u64`, pidfd inode `u64`, single sign-on check `u8` (0 clean, 1 not checked, 2 mapping, 3 traced, 4 yama, 5 unreadable), parent: exe `str16` (0…4096) + name `str8` (0…64), grandparent: the same, then the client's message verbatim (the rest of the packet, 1 byte … 64 KiB) |
| `0x0101` Back | core → broker | connection number | the native reply verbatim (the rest of the packet) |

The core decodes the forwarded client message again with the same codec and re-checks what it can:
the uid is its own, the owner is `exe:` ‖ exe, the operation touches only that owner's entries. It
cannot re-check the identity itself (a pidfd passed along proves nothing: a compromised broker could
pass any same-uid process's). pid is for logs only.

The parent and grandparent are found when the client connects (`identity::parentOf`): the parent's pidfd
is opened by the client's ppid and kept only if the client's ppid is unchanged afterwards, so it cannot name
a recycled pid; the same one level up. An empty exe means not identifiable — no parent but pid 1, or a
non-dumpable process, whose exe no other process of the user may read (`ssh-agent`, `gpg-agent`); the name
is the process's comm, which it chooses itself. Only `Ask` uses them.

The pidfd inode names the client process for the boot (pidfs, 64-bit): it is what B.QS's launch records are
keyed by. The single sign-on check is made by the broker at each `Get` (native) and `GetSecret(s)` (Secret
Service), and at each manager operation (17–24, whose gate it is: [manager.md](manager.md)), not at connect; every
other request carries "not checked" ([sso.md](sso.md)). Both are as good as
the rest of the broker's word.

## 3. Prompt channel — the socketpair on `bsecret-core`'s fd 3, from B.QS

The core asks, B.QS draws the prompt and answers. PINs and consent answers travel only here. The desktop's end is
the library `BSecret::Session` ([session.md](session.md)): it reads these messages and gives the desktop the prompts to
draw, so “B.QS” in the table means B.QS with that library.

| Type | Core → B.QS body | B.QS reply fields (after the status) |
|---|---|---|
| `0x0200` Unlock | custody `u16` (recipient type), label `str8`, tries `i16` (−1 = unknown) | `u8` 0 = cancelled, or 1 followed by the PIN: `u8` length (1…64) ‖ bytes |
| `0x0201` Consent | exe `str16`, label `str16`, operation `u8` (a native type), always `u8` (0/1: whether "always for this program" may be offered) | `u8`: 0 deny, 1 allow once, 2 allow until lock, 3 always for this program (only when offered) |
| `0x0202` State | `locked u8` (0/1) | none: a notification (header `id` 0) |
| `0x0203` ConfirmEnrol | exe `str16`, `u8` count (1…16) × (custody `u16`, label `str8`) | `u8` as Consent: 0 no, else yes |
| `0x0204` NewSecret | custody `u16` (3 TPM → a PIN, 4 → a passphrase) | as Unlock: cancelled, or the secret (1…64 bytes). B.QS asks for it twice and sends it once |
| `0x0205` ShowSecret | custody `u16`, text `str8` (the recovery key) | `u8` as Consent: 0 = not written down (enrolment stops), else written down |
| `0x0206` Ask | asking helper's exe `str16`, requester exe `str16` (empty: not identifiable), requester name `str8`, starter exe `str16`, starter name `str8`, reported `str8`, kind `u8`, title `str8`, description `str16` (≤ 4096), prompt `str8`, ok `str8`, cancel `str8` | as Unlock, with 0…255 bytes: cancelled / no, or 1 followed by the answer (`u8` length ‖ bytes; empty for confirm and message). A new secret is asked twice and sent once |
| `0x0207` SshSign | exe `str16` (ssh), starter exe `str16` (empty: not identifiable), starter name `str8`, user `str8`, host `str8` (empty: not confirmed by known_hosts), fingerprint `str8` (never empty), key label `str8`, ask PIN `u8` (0/1), tries `i16` (−1 = unknown), until lock `u8` (0/1: whether "allow until lock" may be offered) | `u8` as Consent, then the PIN: `u8` length (0…64) ‖ bytes — empty with a deny, and when the PIN was not asked |
| `0x0208` Launch | pidfd inode `u64` | the program B.QS started for that process from a system entry, `str16` (≤ 4096; empty: none). Nothing is drawn ([sso.md](sso.md)) |
| `0x0209` ConfirmSso | exe `str16` | `u8` as Consent, up to 2: 0 = no (single sign-on stays off), else yes |
| `0x020A` ManagerAccess | exe `str16` (the manager) | `u8` as Consent, up to 2: 0 = no, else yes — for this manager process until the vault locks ([manager.md](manager.md)) |
| `0x020B` CardSecret | exe `str16` (the manager), action `u8` (1 change the PIN, 2 change the PUK, 3 unblock the PIN, 4 generate a key), what `u8` (1 the PIN, 2 a new PIN, 3 the PUK, 4 a new PUK, 5 the management key), tries `i16` (the current PIN's or PUK's tries left; −1 otherwise), slot `u8` (for 4: the retired slot; else 0), algorithm `u8` (for the management key: 0x03, 0x08, 0x0A, 0x0C; else 0) | as Unlock: cancelled, or 1 followed by the value (`u8` length 1…64 ‖ bytes): a PIN or PUK as typed, the management key as hexadecimal digits. B.QS asks for a new PIN or PUK twice and sends it once. One value per prompt: an operation's current value and its new one come in two prompts, the first one naming the operation |
| `0x020C` ConfirmCustody | exe `str16` (the manager), rotate `u8` (0/1: something is removed, so a new master), `u8` count (1…32) × (change `u8`: 1 kept, 2 added, 3 removed; custody `u16`; label `str8` (a card's)) — the custodies after the change in their order, then the removed ones | `u8` as Consent, up to 2: 0 = no (nothing changes), else yes |
| `0x020D` RecoveryChoice | again `u8` (0/1: the key typed last was not it) | as Unlock, with 0…64 bytes: cancelled, or 1 followed by `u8` length ‖ bytes — empty: a new key (the core then generates it and shows it with `ShowSecret`); else the recovery key retyped, which the core checks against the vault's recovery recipient (wrong: asked again) |

B.QS draws `Ask` apart from B.Secret's own prompts: the requester and its starter above the program's
text, and never the session's mark (handoff 05, A8). A message the library cannot read, a newer core's prompt type for instance, is
answered with a non-zero status (`Unsupported`, `Malformed`), whatever its type, so the core does not wait for ever.
The core receives the packets of this channel into its SecureArena, so the PIN never lands in ordinary memory.

`Launch` is a question, not a prompt: B.QS answers it at once from its records of what it started from
system entries, and draws nothing. The core asks it only for a release that single sign-on could make (on,
and the broker's check clean), and compares the answer with the requester's executable ([sso.md](sso.md)).
