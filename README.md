# B.Secret

Hardened secret manager for B.QS: each secret is delivered only to the program that owns it, and the
vault opens only with a custody key (a PIV smartcard slot, a TPM, a passphrase or a recovery key).
Work in progress: `bsecret-core`, its broker `bsecretd` and the `bsecret` CLI run, B.QS draws the
prompts, and `bsecretd` serves the Secret Service API (`org.freedesktop.secrets`, for libsecret and
QtKeychain programs) on B.QS's session bus ([docs/secret-service.md](docs/secret-service.md)) and the SSH
agent protocol, signing with the card's PIV AUTH key after a prompt that names the program and the host
([docs/ssh-agent.md](docs/ssh-agent.md)). With single sign-on on, a program B.QS started from the
applications menu gets the secrets the user allowed it "always" without a prompt, if nothing tampers with it
([docs/sso.md](docs/sso.md)). `bsecret-manager` ("B.Secret" in the applications menu) shows every program's entries
and edits them, once B.QS has asked the user ([docs/manager.md](docs/manager.md)). The core
confines itself (namespaces, Landlock, MDWE, seccomp on x86_64 and sparc64), both programs write an audit log to the
user's journal ([docs/hardening.md](docs/hardening.md)).

## Build

Needs CMake >= 3.31, a C++23 compiler, `doctest-dev`, `libsodium-dev`, `libssl-dev`,
`libpcsclite-dev` and `libsystemd-dev` (>= 253, for the broker); the manager needs `qt6-base-dev` (Qt >= 6.8;
`-DBSECRET_WITH_MANAGER=OFF` leaves it out). SafeCpp is taken from an installed
package, else fetched (tag `v1.0`). The TPM custody needs `libtss2-dev`: `-DBSECRET_WITH_TPM=AUTO`
(default) builds it when found, `ON` requires it, `OFF` leaves it out (the Sun Blade has no TPM and
builds without it).

```
cmake -S . -B build -G Ninja
ninja -C build && ctest --test-dir build
```

Host-only test builds (never on sparc64, which has no ASan):

```
cmake -S . -B build-asan -G Ninja -DCMAKE_CXX_COMPILER=clang++ -DBSECRET_SANITIZE='address;undefined'
cmake -S . -B build-fuzz -G Ninja -DCMAKE_CXX_COMPILER=clang++ -DBSECRET_SANITIZE='address;undefined' -DBSECRET_FUZZ=ON
```

Run the unit tests as an ordinary user: root's `CAP_IPC_LOCK` ignores `RLIMIT_MEMLOCK`, which hides
the secure arena's limits. The Secret Service tests start a private `dbus-daemon` and use
`secret-tool` (`libsecret-tools`) and `dbus-monitor`; their cases are skipped without them.

On the Sun Blade: `tools/sync-blade.sh` copies the tree to `/root/src/B.Secret`, builds it with
ninja and runs the tests as root and again as `bogdan` (`tools/blade-test.sh`).

The TPM tests run under `tests/with-swtpm.sh` against a fresh software TPM (package `swtpm`;
ctest reports them skipped without it) and refuse any other TPM. `bsecret-tpm-live [TCTI]` (default
`device:/dev/tpmrm0`) is the round trip on a real TPM, by hand: one seal and one unseal with the same
generated PIN, so it never spends a dictionary-attack try.

The PIV tests replay `tests/apdu/slot83-p384-roundtrip.txt`, sessions recorded with the test card (a
P-384 key in slot 83).
`tools/sync-blade.sh tools/blade-piv-live.sh [--readonly]` repeats the live round trip
(`bsecret-piv-live`: read the slot key, wrap, PIN tries, VERIFY + GENERAL AUTHENTICATE with a card
reset, PIN tries again) as `bogdan` in a logind seat session, and records it again.

## Use

`bsecret-core` is started by B.QS with the prompt channel as fd 3 (it refuses to run otherwise); it
starts `bsecretd`. Then, in that session:

```
bsecret enrol --card 82:main --recovery    # once: B.QS confirms, shows the recovery key
printf %s 'hunter2' | bsecret store 'ssh key' service=ssh
bsecret search service=ssh                 # ID, collection, label, attributes
bsecret get ID                             # B.QS asks for consent first
bsecret lock
bsecret sso on                             # single sign-on: B.QS asks you to confirm; off needs none
```

Taking out the card that opened the vault locks it again (a vault opened otherwise stays open until
`bsecret lock`).

Every entry belongs to the program that stored it (its executable's path); another program cannot
find, read or use it. `bsecret --help` lists every command. **B.Secret** in the applications menu
(`bsecret-manager`) lists, shows, creates, edits and deletes every program's entries; B.QS asks you once, after the
unlock, before it may ([docs/manager.md](docs/manager.md)).

## Layout

| Directory | What | May use |
|---|---|---|
| `src/base` | little-endian Reader/Writer, `Fd`, `SecureArena` (mlocked, not dumped, not forked, sealed), the audit log, the process flags both programs set | libc |
| `src/identity` | the peer of a connected AF_UNIX socket from the kernel (`SO_PEERPIDFD`, `PIDFD_GET_INFO`, exe through the pidfd) and its owner id `exe:<path>`; the single sign-on check of a peer (`Clean`: tracer, mapped files, Yama) | libc |
| `src/proto` | frame codecs of the native API, broker↔core and prompt channels ([docs/protocols.md](docs/protocols.md)); the SSH agent protocol and SSH blobs ([docs/ssh-agent.md](docs/ssh-agent.md)) | base, identity (its `Clean` value) |
| `src/session` | `BSecret::Session` (`libbsecret-session.so`), for the desktop that runs B.Secret: starts `bsecret-core` and holds its prompt channel, turns each prompt into texts, fields and buttons to draw and into the answer, the session's mark ([docs/session.md](docs/session.md)) | base, proto, Qt Core; **nothing else** (tested) |
| `src/crypto` | XChaCha20-Poly1305, HKDF-SHA256, HMAC-SHA256, Argon2id, BLAKE2b MAC, padding, P-384 checks and ephemeral ECDH; for the SSH agent SHA-2, HMAC-SHA1 and Ed25519/ECDSA/RSA verification | the only user of libsodium and libcrypto |
| `src/vault` | vault format v1 ([docs/vault-format.md](docs/vault-format.md)): codec, key schedule, atomic file write, lock | base, crypto |
| `src/custody` | recipients that open the master key: recovery key (also the software test custody), passphrase | vault |
| `src/custody/piv` | PIV card custody, P-384 keys in retired slots only, over an `ApduTransport`; the PIV AUTH key (9A) for the SSH agent's signatures; `PcscTransport` | vault, libpcsclite |
| `src/custody/tpm` | TPM 2.0 custody: a KEK sealed under a PIN, through ESYS (built with `BSECRET_WITH_TPM`) | vault, tpm2-tss |
| `src/core` | `bsecret-core` (started by B.QS, prompt channel on fd 3; spawns `bsecretd`, then confines itself: [docs/hardening.md](docs/hardening.md)) and its request handling: peer re-check, the native operations on the vault, unlock through the custodies and consent, both prompted through B.QS (fd 3) | everything above except Qt and D-Bus |
| `src/broker` | `bsecretd`: the native socket (`$XDG_RUNTIME_DIR/bsecret/socket`), peer identity at connect, every request decoded and forwarded to the core (sd-event); the Secret Service shim on B.QS's bus (sd-bus); the SSH agent socket (`…/bsecret/ssh-agent`, when B.QS turns it on) | base, proto, identity, libsystemd; **no crypto** (tested) |
| `src/manager` | `bsecret-manager`, Qt Widgets: every program's entries by group and program, values on request, create / edit / move / delete; the native socket without blocking the window ([docs/manager.md](docs/manager.md)) | base, proto, Qt Widgets; **no crypto, card, TPM or systemd library** (tested) |
| `src/cli` | `bsecret`, the command-line client; `bsecret-askpass` and `pinentry-bsecret`, which put other programs' questions on B.Secret's prompt path ([docs/askpass-pinentry.md](docs/askpass-pinentry.md)) | base, proto; **no crypto** (tested) |
| `data/dbus` | the config of the session bus B.QS starts: `org.freedesktop.secrets` kept for B.Secret, no monitoring | — |
| `fuzz` | libFuzzer targets: the vault parsers (and, when built, the TPM blobs), every protocol decoder, the card's answers (`fuzz/run.sh BUILD_DIR [SECONDS] [vault\|proto\|piv]`) | host only |

## For a desktop

`find_package(BSecret CONFIG)` gives `BSecret::Session`, the library a desktop runs B.Secret with
([docs/session.md](docs/session.md)); `BSecret_CORE`, the `bsecret-core` to give it; `BSecret_CLI`, the
`bsecret` client; `BSecret_ASKPASS`; `BSecret_SESSION_BUS_CONFIG`, the config to start the session's
bus with (`dbus-run-session --config-file`); and `BSecret::Prompt`, the prompt channel's codec, for the
desktop's own tests. B.QS is the desktop that uses it.
From an installed package, or straight from a build tree with `-DBSecret_DIR=<B.Secret build dir>`.

## License

GPL-3.0-or-later (`LICENSE`), except what other programs link, LGPL-3.0-or-later (`COPYING.LESSER`):
`BSecret::Session` — `src/session` — and `BSecret::Prompt` — `src/base/{Bytes,Error}` and
`src/proto/{Wire,Prompt}`.
