# B.Secret

Hardened secret manager for B.QS: each secret is delivered only to the program that owns it, and the
vault opens only with a custody key (a PIV smartcard slot, later a TPM, a passphrase or a recovery
key). Work in progress: the vault and custody libraries exist; the core, broker and clients do not
yet.

## Build

Needs CMake >= 3.31, a C++23 compiler, `doctest-dev`, and from step 2 on `libsodium-dev`,
`libssl-dev` and `libpcsclite-dev`. SafeCpp is taken from an installed package, else fetched
(tag `v1.0`).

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
the secure arena's limits.

On the Sun Blade: `tools/sync-blade.sh` copies the tree to `/root/src/B.Secret`, builds it with
ninja and runs the tests as root and again as `bogdan` (`tools/blade-test.sh`).

## Layout

| Directory | What | May use |
|---|---|---|
| `src/base` | little-endian Reader/Writer, `Fd`, `SecureArena` (mlocked, not dumped, not forked, sealed) | libc |
| `src/crypto` | XChaCha20-Poly1305, HKDF-SHA256, Argon2id, BLAKE2b MAC, padding, P-256 checks and ephemeral ECDH | the only user of libsodium and libcrypto |
| `src/vault` | vault format v1 ([docs/vault-format.md](docs/vault-format.md)): codec, key schedule, atomic file write, lock | base, crypto |
| `src/custody` | recipients that open the master key: recovery key (also the software test custody), passphrase | vault |
| `fuzz` | libFuzzer target for the vault parsers (`fuzz/run.sh BUILD_DIR [SECONDS]`) | host only |

## License

GPL-3.0-or-later (`LICENSE`). Libraries that other projects link (the B.QS prompt protocol, a
client library) will be LGPL-3.0-or-later; there are none yet.
