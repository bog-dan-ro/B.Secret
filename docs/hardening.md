# Hardening

What the two programs do to themselves once they run, what that buys and what it does not, and the
audit log. Code: `src/core/Confine.*` (the core), `src/base/Process.*` (the flags both set),
`src/base/Audit.*`; tests: `tests/ConfineTests.cpp`, the confinement and audit cases in
`tests/ServiceTests.cpp`, `fuzz/FuzzPiv.cpp`.

## What it guards against

The primary threat is malware running as the user (design §2). Confining a B.Secret process takes
nothing away from such malware: a process of the same user that could exploit the broker or the core
can already read the user's files, use the network and talk to the user bus, and an exploited core hands
over every secret through its own client connection anyway. Against it the guarantees are the vault's
encryption under a custody key, owner-bound entries and B.QS's consent prompts.

Confinement stops an attacker who reaches a parser **with less than the user's power** and wants a
foothold: a malicious smartcard or TPM answer (the core parses both), and later confined clients
(sandboxed programs) attacking the broker through the native socket or the Secret Service.

## The two processes

| | `bsecret-core` | `bsecretd` |
|---|---|---|
| non-dumpable | from `main` on | from `main` on |
| `no_new_privs` | yes | yes |
| MDWE (`PR_SET_MDWE`) | yes; **not on sparc64** | yes |
| own user, network and IPC namespaces, no capabilities | yes | no |
| Landlock | yes | **no** |
| seccomp | x86_64, sparc64 (a kernel with filter mode) | no |
| working directory | `/` | `/` |
| applied | after the vault lock and the broker's spawn, before the first request | after its socket and bus connection, before the first event |

Neither program forks or execs after its start (the core spawns the broker once, before it confines
itself) and neither runs a thread.

### The core

In this order:

1. **Namespaces.** `unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWIPC)`, uid and gid mapped to
   themselves, `setgroups` denied, then every capability dropped (the creator of a user namespace holds
   all of them inside it). The network namespace has only a down loopback: no IP traffic, ICMP included.
   Pathname sockets still cross it, so pcscd, the TPM, the system bus and `/dev/log` stay reachable, and
   pcscd's polkit check and the TPM device's group check pass (measured). Two rules of the kernel decide
   the order:
   - A program exec'd inside a user namespace its own user created can be traced and read by every
     process of that user, non-dumpable or not, Yama 1 included: the namespace's owner holds
     `CAP_SYS_PTRACE` in it, and a process's namespace for that check is fixed at exec. So the core
     unshares after its own exec, and **spawns the broker before it unshares**.
   - The uid and gid maps can only be written while the process is dumpable; the core is dumpable for
     those three writes, with nothing secret in memory yet.
2. **`no_new_privs`.**
3. **Landlock**, one ruleset built from the running ABI. Every filesystem right the ABI has is handled;
   granted:

   | Path | Rights | Why |
   |---|---|---|
   | the vault directory | read and write files, read the directory, create and remove regular files | the vault, its temporary copy, the rename over it, the directory fsync |
   | `/usr/lib`, `/lib`, `/usr/lib64`, `/lib64`, `/etc/ld.so.cache` | read files | libraries loaded late: pcsclite's real library at the first card use, the TCTI on every TPM operation. No execute right: dlopen does not need one, so **nothing can be exec'd** |
   | `/run/pcscd` | connect to its socket (ABI 9) | the card |
   | the directory of `/dev/log`'s socket | connect (ABI 9) | syslog reconnects after a journald restart |
   | `/dev/tpmrm0`, `/dev/tpm0` (TPM builds) | read, write | the device TCTI |
   | `/run/dbus/system_bus_socket` (TPM builds) | connect (ABI 9) | tabrmd's TCTI |

   TCP and UDP are handled with no rule (ABI 4, 10), abstract sockets and signals are scoped (ABI 6),
   and on ABI 12 namespace and capability use are handled with no rule. A rule whose path does not exist
   is skipped and reported (no `/run/pcscd`: no card). The core reads `/proc/self/exe` before this and
   no `/proc` file after it; libsodium and libcrypto are initialised before it, libcrypto **without its
   config file**, so no config parser runs. (Test builds with sanitizers may also read their own
   `/proc/<pid>`, for LeakSanitizer.)
4. **MDWE** (no memory that was writable becomes executable), **except on sparc64**: there the segment
   holding the PLT is writable and executable in every object (the SPARC PLT is patched code), so MDWE
   makes every later dlopen fail ("failed to map segment") — pcsclite loads its real library at the first
   card use, so the card would be gone. Every dynamically linked sparc64 process has such pages anyway.
5. **seccomp**, on x86_64 and on sparc64 (where only the Sun Blade's kernel has filter mode, since
   `7.3.10-1+sparc64.2`): any other architecture kills the process — x32 on x86_64, the 32-bit ABI on
   sparc64, which any task can reach with `ta 0x10`; `socket()` other than `AF_UNIX` fails with
   `EAFNOSUPPORT`; `unshare`, `setns` and `clone` with a namespace flag with `EPERM`; `clone3` (whose
   flags a filter cannot read) and `io_uring` (whose operations bypass seccomp) with `ENOSYS`. On sparc64
   also `socketcall(SYS_SOCKET, …)` with `ENOSYS`, as the family is behind a pointer the filter cannot
   read; glibc calls `socket()` directly and uses `socketcall` only for `bind` and `listen`, which stay
   allowed. sparc64 arguments are big-endian 64-bit words: the filter reads the low half, which is all
   the kernel reads of a socket family or of `clone`'s flags.

What the kernel lacks or the system refuses is logged and the core runs without it; anything else that
fails makes it exit with 1, which B.QS treats as final, so a broken policy shows as "no secrets" instead of
a half-confined core:

| Situation | Then |
|---|---|
| no Landlock, or an ABI without some right (unix sockets < 9, UDP < 10, scopes < 6, permissions < 12) | the rest applies; the `start` line names what is missing |
| user namespaces refused (sysctl, AppArmor, the namespace limit) | no namespaces; logged |
| no seccomp filter mode (a sparc64 kernel without the port), neither x86_64 nor sparc64; no MDWE (before 6.3), sparc64 | logged |
| a rule on an existing path, `restrict_self`, a map write after `unshare` succeeded, `capset`, a filter the kernel supports | exit 1 |

The core is dumpable from its exec until `main`'s first line and again for the three map writes. Where
Yama is 0, a process of the user could attach in those windows — but there it can attach to B.QS itself
at any time.

### The broker

`no_new_privs` and MDWE only, after its socket and bus connection. It is **not landlocked**: Landlock
refuses a confined process any access to `/proc/<pid>/exe` and `/proc/<pid>/maps` of a process outside
its domain — whatever the domain handles, a TCP-only domain too — and those reads are how the broker
identifies its clients (and what single sign-on checks, [sso.md](sso.md)). `PIDFD_GET_INFO`
has no executable. A namespace without Landlock would protect nothing: the broker would still be one
`connect()` away from the user bus. So a compromised broker can still claim any client's identity
([protocols.md](protocols.md) §2).

The way to confine it, once confined clients exist: split an unconfined parent that only answers "who is
this pidfd" (the executable and whatever single sign-on checks, from kernel objects, no parser) from a
landlocked child that parses everything.

A client that made itself non-dumpable (`ssh-agent`, `gpg-agent` do) hides its `exe` and `maps` from
every process of the user without `CAP_SYS_PTRACE`: the broker cannot identify it and refuses it.

With the SSH agent on ([ssh-agent.md](ssh-agent.md)) the broker also reads, for an `ssh` client, its
`/proc/<pid>/cmdline` (checked against the pidfd like the exe) and the user's and the system's known_hosts
files. It still holds no key and verifies nothing: the core checks the session-bind and the names.

At each release request (`Get`, `GetSecret(s)`) and each manager operation ([manager.md](manager.md)) the broker
makes the single sign-on check ([sso.md](sso.md)): the client's `/proc/<pid>/status` (`TracerPid`) and `maps`, checked against the pidfd like
the exe, `stat` and `faccessat` of every file the client has mapped executable and of each directory above
it, and `/proc/sys/kernel/yama/ptrace_scope`. 6–15 ms per request on the blade for a desktop program.

### A worker

There is none: nothing needs one. When one is added, the rule above holds: spawn it before the core
enters its namespace and let it unshare after its own exec.

## The audit log

Both programs write one line per event to **syslog(3)**, ident `bsecret-core` / `bsecretd`, facility
`LOG_AUTHPRIV`. journald files them in the user's own journal, which he can read and no process of his
can change:

```
journalctl --user -t bsecret-core -t bsecretd
```

(Where rsyslog takes `authpriv`, the lines land in a root-only file instead.) Each line is an event name
and `key=value` fields; a value keeps printable ASCII and escapes everything else, and `"`, `\` and `=`,
as `\xHH`, so an executable's path cannot forge a field or a line:

| Event | Fields |
|---|---|
| `start` | `applied`, `missing` (what confinement did; the broker's `nnp,mdwe`), or `result`, `detail` when it failed |
| `unlock` | `custody` (card, tpm, passphrase, recovery), `result` (`ok`, `cancelled`, `pin-refused` with the tries left as `detail`, `pin-blocked`, other errors) — one line per attempt |
| `store`, `get`, `delete`, `hmac`, `derive`, `update`, `unmark` | `exe` (the owner), `id`, `decision` for `get` (`once`, `until-lock`, `granted` by an earlier "until lock", `denied`; single sign-on: `always` when the user chose it, `sso` for a silent release; `manager` for a value released to the manager), `by=manager` when the manager made the change ([manager.md](manager.md); `unmark` only from it), `sso` on a `get` of a marked entry that single sign-on did not release while on (`mapping`, `traced`, `yama`, `unreadable`, `not-checked`, `launch`: [sso.md](sso.md)), `result` (`ok`, `not-found`, …) |
| `sso` | `exe`, `state` (`on`, `off`), `result` |
| `manager` | `exe` (the manager), `decision` (`granted`, `denied`): B.QS's ManagerAccess prompt |
| `manager-list` | `exe`, `entries`: the manager starts listing every program's entries |
| `enrol` | `exe`, `custodies`, `result` |
| `card-pin` | `exe` (the manager), `action` (`change-pin`, `change-puk`, `unblock-pin`), `result`, `detail` when it failed (the tries left after a refused PIN or PUK) ([manager.md](manager.md)) |
| `card-generate` | `exe` (the manager), `slot` (hex), `reason` (`not-retired`, `custody`, `holds-key`, or `-`), `result` |
| `custody` | `exe` (the manager), `custodies` (the types after the change, in order), `removed` (the types removed, `-` for none), `rotated` (`yes`: a new master), `recovery` (`retyped`, `new`, or `-`: how a vault's recovery key went through a new master), `result` ([manager.md](manager.md)) |
| `ssh-sign` | `exe` (the program that connected to the agent socket), `starter`, `user`, `host` (the confirmed name, else the host key's fingerprint), `decision` (as `get`), `result` |
| `lock` | `exe` (`-` when the core locks by itself), `reason` (`request`; `card-removed`, `card-unknown` when the card that opened the vault left its reader or could not be checked), `result` |
| `refused` | `reason`: `manager` (a manager operation — `CustodySet` and the card's included — from anyone but the installed manager, clean, started by B.QS; with `exe` and `sso`), `peer` (the core's re-check of the broker's word), `malformed-forward`, `oversized-forward`, `oversized`, `unidentifiable`, `uid`, `owner`; on the agent socket also `agent-forwarding`, `session-bind` (a second one), with `socket=ssh-agent` for the identity reasons |
| `bus-name-taken` | `name`, `owner` (the program that holds `org.freedesktop.secrets`) |

Never logged: values, PINs, PUKs, the card's management key, passphrases, recovery keys, labels (a card custody's
too), attributes, collection names, message bytes. Not logged: `Status`, `Search`, `Item` (frequent, release nothing) and `CardInfo` (public key
metadata any process of the user can read from the card itself). What a reader of the journal —
any process of the user, or someone with the disk — learns: which programs used B.Secret, when, with
which (random) secret ids, and when the vault was unlocked and locked.

`BSECRET_AUDIT=stderr` writes the lines to stderr instead; the tests set it. B.QS's environment filter
does not pass it to the core.

## Smaller measures

- The core sets `TSS2_LOG=all+none`: a planted vault cannot make the TSS write to its log.
- `memfd_secret` is not used for the arena: it would only add protection from the kernel, which is out of
  scope (design §18), and while any secret memory exists the kernel refuses hibernation.
- `fuzz/run.sh BUILD_DIR [SECONDS] piv` fuzzes the card's answers: `readSlotKey`, `pinTries`, `unwrap` and the
  manager's `cardState`, `pukTries`, `changePin` and `generate` against a transport that returns fuzzer-chosen
  responses, seeded with every recorded test card session (`tests/apdu/`).
- The card's management key is 3DES or AES, both in libcrypto's default provider (`crypto::blockCipher`, one block,
  ECB); single DES, which would need the legacy provider and so a config file, is never used.
