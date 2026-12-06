# Vault format v1

The file `$XDG_DATA_HOME/bsecret/vault` (directory 0700, file 0600), one per user, written only by
the core that holds the `flock` on `vault.lock`. Code: `src/vault/`. All integers are
**little-endian**, so a vault moves between sparc64 and amd64 unchanged. Every length is checked
before use.

```
Header            64 bytes
RecipientTable    n_recipients × Recipient
Index             nonce[24] ‖ XChaCha20-Poly1305(K_index, IndexPlaintext, AAD = the 64 header bytes)
Payloads          records, addressed from the index
FileMAC           32 bytes = BLAKE2b-256 keyed with K_file over every byte before it
```

The file size must equal 64 + recipient table + index + payloads + 32 exactly.

Reading order: header → recipient table (not authenticated) → unwrap M with a custody → verify
the FileMAC → decrypt and parse the index. Records are decrypted one at a time on request.

## Header

| Off | Size | Field | Reader rule |
|---|---|---|---|
| 0 | 8 | magic `"BSECRET\0"` | |
| 8 | 2 | version = 1 | else unsupported |
| 10 | 2 | suite = 1 (HKDF-SHA256, XChaCha20-Poly1305, BLAKE2b-256) | else unsupported |
| 12 | 4 | flags = 0 | any bit set: unsupported |
| 16 | 16 | vault id (random, fixed for the vault's life) | |
| 32 | 8 | epoch (+1 on every write) | no external check in v1 (see below) |
| 40 | 2 | n_recipients | 1…16 |
| 42 | 2 | reserved = 0 | |
| 44 | 4 | recipient table bytes | ≤ 64 KiB |
| 48 | 8 | index bytes | 44 … 16 MiB |
| 56 | 8 | payload bytes | ≤ 1 GiB |

## Recipients

Each: `type u16 | flags u16 | body_len u32 | body`. Flags bit 0 = critical: a reader that does not
know the type must refuse the vault; it skips an unknown non-critical recipient and writes it back
unchanged. Bits 1–15 are reserved and must be 0.

Every body ends with `nonce[24] ‖ wrapped_M[48]` = XChaCha20-Poly1305(KEK, M, AAD = vault_id ‖
type (u16) ‖ body-before-nonce).

| Type | Recipient | Body before the wrap | KEK |
|---|---|---|---|
| 1 | PIV slot, P-256 | slot u8 (retired key-management slot 0x82…0x95 only), alg u8 = 0x11, card public point [65], ephemeral public point [65], label (u8 length ≤ 64, UTF-8) | HKDF(IKM = ECDH x, salt = ephemeral point, info = `"B.Secret v1 piv"` ‖ vault_id ‖ slot) |
| 2 | PIV slot, P-384 | as type 1 with alg 0x14 and 97-byte points | as type 1 (ECDH x is 48 bytes) |
| 3 | TPM 2.0 sealed KEK | defined with the TPM custody (opaque to v1 readers) | unsealed by the TPM |
| 4 | Passphrase | salt [16], ops u32 (1…16), memory KiB u32 (8 KiB … 4 GiB) | HKDF(IKM = Argon2id(passphrase, salt, ops, memory), **empty salt**, info = `"B.Secret v1 passphrase"` ‖ vault_id) |
| 5 | Recovery key | salt [16] | HKDF(IKM = the 128-bit recovery key, salt, info = `"B.Secret v1 recovery"` ‖ vault_id) |

Points are uncompressed (`04 ‖ x ‖ y`). The bounds on the Argon2id parameters stop a planted file
from making the core spin or exhaust memory. The recovery key is shown once as 26 RFC 4648
base32 characters in groups of four (`ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ`); input is
case-insensitive and ignores `-` and spaces; the two padding bits must be zero.

Removing a recipient must rotate M; without rotation an old copy of the file plus the removed
secret still opens the current master.

## Key schedule

All HKDF-SHA256 from M with salt = vault_id:

```
K_index    = HKDF(M, info = "B.Secret v1 index")
K_file     = HKDF(M, info = "B.Secret v1 file-mac")
K_owner(o) = HKDF(M, info = "B.Secret v1 owner" ‖ owner(o))
owner(o)   = u8 length ‖ o          (o is 1…255 bytes; the same encoding in every AAD)
DK         = 32 random bytes per secret
```

## Index plaintext

`count u32`, then `count` entries:

| Field | Encoding |
|---|---|
| secret id | 16 bytes, random |
| owner | u8 length (1…255) ‖ bytes, from the identity layer (e.g. `exe:/usr/bin/ksshaskpass`) |
| collection | u8 length ‖ UTF-8 |
| label | u16 length ‖ UTF-8 |
| attributes | u16 count, each: name (u8 length ‖ UTF-8), value (u16 length ‖ UTF-8) |
| content type | u8 length ‖ UTF-8 |
| created, modified | u64 seconds since the epoch |
| record version | u64: the vault epoch at which the value was last written |
| policy | u32 (tier and consent rule; defined by the core) |
| wrapped DK | nonce[24] ‖ XChaCha20-Poly1305(K_owner(o), DK, AAD = vault_id ‖ owner(o) ‖ secret id) [48] |
| payload offset | u64, into the payload area |
| payload length | u32: 24 + 16 + a multiple of 64, at least 104, at most 24 + 16 + (1 MiB + 64) |

The entries must use the index exactly; nothing may follow the last one.

## Payload records

`nonce[24] ‖ XChaCha20-Poly1305(DK, pad64(value), AAD = vault_id ‖ owner(o) ‖ secret id ‖ record
version u64)`; `pad64` is ISO/IEC 7816-4 padding to a multiple of 64 bytes (libsodium `sodium_pad`,
always 1…64 bytes added). Values are at most 1 MiB. In practice the core decrypts a value into its
1 MiB secure arena, which also holds its keys, so the usable maximum is somewhat lower.

Unwrapping DK and decrypting the record both use the owner the request comes from, not the owner
stored in the entry: a core bug that serves owner A from owner B's entry fails there.

## Integrity and rollback

Records carry their own record version, not the vault epoch (approved deviation R8 from the design,
which put the epoch in every record): the FileMAC over the header (which holds the epoch) and every
other byte ties the whole file to one epoch, so records mixed from two versions of the file fail
the FileMAC. Restoring a whole older file is not detected in v1 (decision 4): there is no external
epoch store yet.

## Writes

Serialize to `vault.tmp-XXXXXX` in the same directory (`mkostemp`: `O_EXCL`, 0600) → `fsync` →
`rename` over `vault` → `fsync` the directory. A crash leaves the old or the new file.

## What an offline reader learns

The vault id, the epoch, the recipient set (types, slots, card public keys, labels, Argon2id
parameters), the number of secrets and their padded sizes. Owners, names, attributes and values
are encrypted.
