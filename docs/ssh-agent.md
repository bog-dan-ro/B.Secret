# B.Secret as the session's SSH agent

With B.QS's setting `[Secret] sshAgent` on (the default), `bsecretd` serves the OpenSSH agent protocol on
`$XDG_RUNTIME_DIR/bsecret/ssh-agent` and B.QS gives every program it starts `SSH_AUTH_SOCK` pointing there,
`SSH_ASKPASS=bsecret-askpass` and `SSH_ASKPASS_REQUIRE=prefer` (handoff 05, B). No `ssh-agent` runs. Off,
B.QS starts a plain `ssh-agent` instead, whose confirmations (`ssh-add -c`) go through `bsecret-askpass`;
then any program of the user can sign with what it holds, and a card it used through PKCS#11 stays
verified — the problems this agent removes.

## What it does

- **Keys**: the card's PIV AUTH key (slot 9A), a P-384 key, offered as `ecdsa-sha2-nistp384` with the
  comment `PIV AUTH`. No card, or no P-384 key in 9A: no identity. File keys come later (A6).
- **Requests**: `REQUEST_IDENTITIES`, `SIGN_REQUEST` and the extension `session-bind@openssh.com`.
  Everything else — adding, removing, locking, other extensions — is answered `FAILURE`.
- **Only logins are signed**: the data must be a userauth `publickey` (or
  `publickey-hostbound-v00@openssh.com`) request for `ssh-connection` with the card's key. `ssh-keygen -Y sign`
  and anything else is refused.
- **Every signature asks** (A4), unless the user chose "Allow until locked" for this program and this host
  earlier. B.QS draws the prompt on B.Secret's trusted path, with the session's mark:

  > /usr/bin/ssh, started by /usr/bin/bash, wants to log in as “bogdan” to blade with the key ‘PIV AUTH’.
  > Host key: SHA256:…

  Deny (where the prompt starts), Allow once, Allow until locked (only while the vault is unlocked: a lock
  ends it).
- **The card PIN** is kept in the core while the vault is unlocked (A3): from a card unlock, or typed in a
  sign prompt then. Otherwise the sign prompt asks for it too, and it is not kept. A kept PIN that the
  card refuses (changed elsewhere) costs one try and is dropped; it is never tried on the last try. The card
  is reset after every signature, so it is not left verified for other PC/SC clients.
- **No agent forwarding** (A5): a session-bind with `is_forwarding` set, or a second one on the same
  connection, gets `FAILURE`, and that connection is served nothing more.

## Which host

ssh binds each agent connection to its session first: `session-bind@openssh.com` carries the server's host
key, the session id and the server's signature over that id. The broker keeps it per connection; the core
verifies it before anything else (Ed25519, ECDSA P-256/P-384/P-521, RSA with SHA-256 or SHA-512 and at
least 2048 bits; `ssh-rsa`'s SHA-1 is refused) and requires the session id in the request to be the bound
one. A request without a binding that holds is refused before the card is touched and before any prompt.

The host key is therefore the one the server proved it holds. Its **name** is shown only when known_hosts
confirms it: the broker reads the destination from the command line of the connecting process — when its
executable is `ssh` — following OpenSSH 10.6's rules (`[user@]host`, `ssh://[user@]host[:port]`, the first
of `-p`, `-o Port` and the URI's port, the first `-o HostName` with `%h`, lowercased), and passes the
host-name fields of the lines in `~/.ssh/known_hosts`, `~/.ssh/known_hosts2`, `/etc/ssh/ssh_known_hosts` and
`/etc/ssh/ssh_known_hosts2` whose key is the bound host key. The core shows the name only if one of those
fields names it — exactly, or hashed (`|1|salt|hash`, HMAC-SHA1) — and no negation does; wildcard patterns
confirm nothing. Otherwise the prompt says the host is one known_hosts does not confirm, and shows the
fingerprint, as it always does.

Code: `src/broker/Agent.*` (the socket), `src/proto/SshAgent.*` (the protocol, SSH blobs, the destination,
known_hosts lines), `src/core/Ssh.cpp` (the checks, the prompt, the signature), `src/custody/piv/Piv.*`
(`readAuthKey`, `signAuth`), `src/crypto/Verify.cpp`. Tests: `tests/SshTests.cpp`, `tests/SshCoreTests.cpp`
(a fake card with real keys), `tests/AgentTests.cpp` (the real programs, no card), `tests/PivTests.cpp`
(a recorded 9A session); fuzzing: `fuzz/FuzzSsh.cpp`.

## Limits

- The name is as good as the user's known_hosts and ssh's command line: a process of the user can edit
  known_hosts, or run the real ssh with a command line of its choosing. What it cannot change is the
  requester the prompt names (from the kernel) and the host key (proven by the server).
- `~/.ssh/config` is not read: `ssh blade` with `Host blade` / `HostName 192.168.0.25` gives a name
  known_hosts does not hold, and the prompt shows the fingerprint. So do `-o HostKeyAlias`, a
  `UserKnownHostsFile` elsewhere, and a `Port` set only in the config.
- Clients that send no session-bind (OpenSSH before 8.9, other implementations) get no signature.
- ssh, git and scp spawned by a program are named as such: the requester is the process that connected to
  the socket, its starter the process that started it.
